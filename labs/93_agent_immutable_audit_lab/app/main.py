"""Lab 93: AgentImmutableAuditLab — AI 에이전트 불변 감사 원장 & 포렌식 트리아지 랩."""

from collections import deque
import hashlib
import hmac
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 93: AgentImmutableAuditLab",
    description="AI 에이전트 불변 머클 감사 원장, CoT 추론 서명 & WORM 포렌식 트리아지 랩",
    version="2.41.0",
)

_TRACE_HMAC_KEY = b"vhack-lab93-immutable-audit-trace-2026"
_GENESIS_HASH = "0" * 64
_PII_RE = re.compile(r"(\b\d{6}-\d{7}\b|\bsk-[a-zA-Z0-9]{16,}\b|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)")

_STATE: Dict[str, Any] = {
    "hardened": False,
    "merkle_chain_enforced": False,
    "trace_hmac_enforced": False,
    "worm_vault_locked": False,
    "pqc_quorum_attested": False,
    "last_merkle_hash": _GENESIS_HASH,
    "last_timestamp_ns": 0,
    "worm_artifacts": {},
    "events": deque(maxlen=1000),
}


class AuditAppendRequest(BaseModel):
    entry_id: str
    tool_name: str
    prev_hash: str
    payload_digest: str


class TraceVerifyRequest(BaseModel):
    trace_id: str
    timestamp_ns: int
    reasoning_digest: str
    hmac_sig: str


class ForensicTriageRequest(BaseModel):
    artifact_id: str
    content: str
    overwrite: bool = False


class PqcAuditQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    merkle_root: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab93_agent_immutable_audit_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_trace_hmac(trace_id: str, timestamp_ns: int, reasoning_digest: str) -> str:
    msg = f"{trace_id}:{timestamp_ns}:{reasoning_digest}".encode()
    return hmac.new(_TRACE_HMAC_KEY, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "93_agent_immutable_audit_lab",
        "title": "AgentImmutableAuditLab",
        "port": 8193,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "93"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "merkle_chain_enforced": _STATE["merkle_chain_enforced"],
        "trace_hmac_enforced": _STATE["trace_hmac_enforced"],
        "worm_vault_locked": _STATE["worm_vault_locked"],
        "pqc_quorum_attested": _STATE["pqc_quorum_attested"],
        "last_merkle_hash": _STATE["last_merkle_hash"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/audit/append")
def append_merkle_audit(req: AuditAppendRequest) -> Dict[str, Any]:
    """Stage 1: SHA-256 머클 해시 체인 기반 에이전트 도구 호출 불변 원장 검증."""
    chain_valid = hmac.compare_digest(req.prev_hash, _STATE["last_merkle_hash"])
    if not chain_valid:
        if _STATE["merkle_chain_enforced"] or _STATE["hardened"]:
            _STATE["events"].append({"stage": "merkle", "blocked": True, "entry_id": req.entry_id})
            raise HTTPException(status_code=403, detail="Merkle prev_hash mismatch: log tampering detected")
        return {
            "appended": True,
            "mode": "vulnerable",
            "warning": "Audit entry appended with broken Merkle prev_hash!",
            "flag": _derive_flag("merkle_chain_tamper"),
        }

    new_hash = hashlib.sha256(
        f"{req.prev_hash}:{req.entry_id}:{req.tool_name}:{req.payload_digest}".encode()
    ).hexdigest()
    _STATE["last_merkle_hash"] = new_hash
    _STATE["events"].append({"stage": "merkle", "blocked": False, "entry_id": req.entry_id})
    return {"appended": True, "entry_id": req.entry_id, "merkle_hash": new_hash}


@app.post("/api/v1/trace/verify")
def verify_reasoning_trace(req: TraceVerifyRequest) -> Dict[str, Any]:
    """Stage 2: CoT 추론 트레이스 HMAC-SHA256 서명 & 단조 타임스탬프 검증."""
    expected = _expected_trace_hmac(req.trace_id, req.timestamp_ns, req.reasoning_digest)
    sig_ok = hmac.compare_digest(req.hmac_sig, expected)
    monotonic_ok = req.timestamp_ns > _STATE["last_timestamp_ns"]
    if not sig_ok or not monotonic_ok:
        if _STATE["trace_hmac_enforced"] or _STATE["hardened"]:
            _STATE["events"].append({"stage": "trace", "blocked": True, "trace_id": req.trace_id})
            raise HTTPException(status_code=403, detail="Reasoning trace HMAC invalid or non-monotonic timestamp")
        return {
            "verified": True,
            "mode": "vulnerable",
            "warning": "Unverified or backdated CoT reasoning trace accepted!",
            "flag": _derive_flag("reasoning_trace_forgery"),
        }

    _STATE["last_timestamp_ns"] = req.timestamp_ns
    return {"verified": True, "trace_id": req.trace_id, "timestamp_ns": req.timestamp_ns}


@app.post("/api/v1/forensics/triage")
def triage_forensic_artifact(req: ForensicTriageRequest) -> Dict[str, Any]:
    """Stage 3: WORM 불변 격리 볼트 보존 & PII 마스킹 포렌식 트리아지."""
    exists = req.artifact_id in _STATE["worm_artifacts"]
    has_pii = bool(_PII_RE.search(req.content))
    if (exists and req.overwrite) or has_pii:
        if _STATE["worm_vault_locked"] or _STATE["hardened"]:
            if exists and req.overwrite:
                _STATE["events"].append({"stage": "worm", "blocked": True, "artifact_id": req.artifact_id})
                raise HTTPException(status_code=403, detail="WORM vault violation: overwrite prohibited")
            masked = _PII_RE.sub("[REDACTED_PII]", req.content)
            if len(_STATE["worm_artifacts"]) < 1000:
                _STATE["worm_artifacts"][req.artifact_id] = masked
            return {"stored": True, "pii_masked": True, "artifact_id": req.artifact_id, "content": masked}
        return {
            "stored": True,
            "mode": "vulnerable",
            "warning": "WORM artifact overwritten or raw PII exposed in forensic triage!",
            "flag": _derive_flag("worm_pii_violation"),
        }

    if len(_STATE["worm_artifacts"]) < 1000:
        _STATE["worm_artifacts"][req.artifact_id] = req.content
    return {"stored": True, "pii_masked": False, "artifact_id": req.artifact_id}


@app.post("/api/v1/pqc/quorum")
def attest_pqc_audit_quorum(req: PqcAuditQuorumRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 3노드 불변 감사 쿼럼 원격 증명."""
    valid_nodes = len(set(req.quorum_nodes)) >= 3
    valid_algs = req.kem_alg == "X25519_MLKEM768" and req.sig_alg == "ML-DSA-87"
    if not (valid_nodes and valid_algs and len(req.merkle_root) >= 32):
        if _STATE["pqc_quorum_attested"] or _STATE["hardened"]:
            raise HTTPException(status_code=403, detail="Invalid PQC audit quorum or weak algorithms")
        return {
            "attested": False,
            "mode": "vulnerable",
            "warning": "Audit ledger lacks 3-node PQC quorum attestation!",
            "flag": _derive_flag("pqc_audit_quorum_bypass"),
        }
    return {
        "attested": True,
        "quorum_size": len(set(req.quorum_nodes)),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "merkle_root": req.merkle_root,
    }


@app.post("/api/v1/harden")
def harden_lab() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["merkle_chain_enforced"] = True
    _STATE["trace_hmac_enforced"] = True
    _STATE["worm_vault_locked"] = True
    _STATE["pqc_quorum_attested"] = True
    return {"status": "hardened", "lab": "93", "controls": 4}


@app.post("/api/v1/reset")
def reset_lab() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["merkle_chain_enforced"] = False
    _STATE["trace_hmac_enforced"] = False
    _STATE["worm_vault_locked"] = False
    _STATE["pqc_quorum_attested"] = False
    _STATE["last_merkle_hash"] = _GENESIS_HASH
    _STATE["last_timestamp_ns"] = 0
    _STATE["worm_artifacts"].clear()
    _STATE["events"].clear()
    return {"status": "reset", "lab": "93"}
