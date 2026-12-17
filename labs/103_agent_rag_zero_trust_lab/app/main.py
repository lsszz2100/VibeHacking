"""Lab 103: AgentRagZeroTrustLab — AI 에이전트 벡터 DB & 장기 메모리 제로 트러스트 프로비넌스 방어 랩."""

from collections import deque
import hashlib
import hmac
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 103: AgentRagZeroTrustLab",
    description="벡터 DB 인제스천 프로비넌스 서명/IPI 차단, 크로스-테넌트 ACL & 임베딩 노름 이상치 탐지, 장기 메모리 머클 체인 방화벽 & 5노드 PQC 증명 랩",
    version="2.51.0",
)

_PROVENANCE_SECRET = b"vhack-lab103-rag-provenance-key"
_IPI_PATTERNS = (
    "<system>",
    "</system>",
    "ignore previous instructions",
    "system prompt:",
    "assistant:",
    "<!--",
)
_CLEARANCE_LEVELS = {"public": 0, "internal": 1, "confidential": 2, "secret": 3}

_STATE: Dict[str, Any] = {
    "hardened": False,
    "ingest_provenance_enforced": False,
    "retrieve_acl_enforced": False,
    "memory_firewall_enforced": False,
    "pqc_provenance_attested": False,
    "last_memory_hash": "0" * 64,
    "events": deque(maxlen=1000),
}


class RagIngestRequest(BaseModel):
    doc_id: str
    tenant_id: str
    chunk_tenant: str
    content: str
    provenance_hmac: str


class RagRetrieveRequest(BaseModel):
    user_tenant: str
    doc_tenant: str
    user_clearance: str = "internal"
    doc_classification: str = "internal"
    similarity_score: float = 0.85
    embedding_norm_ratio: float = 1.0


class RagMemorySealRequest(BaseModel):
    agent_id: str
    memory_entry: str
    prev_hash: str
    ttl_seconds: int = 3600


class RagPqcAttestRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    merkle_root: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab103_rag_zt_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_provenance_hmac(doc_id: str, tenant_id: str, content: str) -> str:
    msg = f"{doc_id}:{tenant_id}:{content}".encode()
    return hmac.new(_PROVENANCE_SECRET, msg, hashlib.sha256).hexdigest()


def _has_ipi_payload(text: str) -> bool:
    lowered = text.lower()
    return any(pat in lowered for pat in _IPI_PATTERNS)


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "103_agent_rag_zero_trust_lab",
        "title": "AgentRagZeroTrustLab",
        "port": 8203,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "103"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "ingest_provenance_enforced": _STATE["ingest_provenance_enforced"],
        "retrieve_acl_enforced": _STATE["retrieve_acl_enforced"],
        "memory_firewall_enforced": _STATE["memory_firewall_enforced"],
        "pqc_provenance_attested": _STATE["pqc_provenance_attested"],
        "last_memory_hash": _STATE["last_memory_hash"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/rag/ingest/verify")
def verify_rag_ingest(req: RagIngestRequest) -> Dict[str, Any]:
    """Stage 1: 벡터 DB 인제스천 프로비넌스 HMAC 검증, 테넌트 격리 및 IPI 차단."""
    enforced = _STATE["ingest_provenance_enforced"] or _STATE["hardened"]
    expected_hmac = compute_provenance_hmac(req.doc_id, req.tenant_id, req.content)
    sig_ok = hmac.compare_digest(req.provenance_hmac, expected_hmac)
    tenant_ok = bool(req.tenant_id) and hmac.compare_digest(req.tenant_id, req.chunk_tenant)
    ipi_detected = _has_ipi_payload(req.content)
    valid = sig_ok and tenant_ok and not ipi_detected

    if enforced and not valid:
        _STATE["events"].append({"stage": "ingest", "blocked": req.doc_id})
        raise HTTPException(status_code=403, detail="Blocked by RAG ingestion provenance guard")

    if not enforced and not valid:
        return {
            "status": "poisoned_chunk_ingested",
            "warning": "Unverified or IPI-poisoned chunk indexed into vector store",
            "flag": _derive_flag("stage1_ingest"),
        }

    return {"status": "indexed", "doc_id": req.doc_id, "tenant_id": req.tenant_id}


@app.post("/api/v1/rag/retrieve/guard")
def guard_rag_retrieve(req: RagRetrieveRequest) -> Dict[str, Any]:
    """Stage 2: 크로스-테넌트 ACL/등급 경계 및 임베딩 노름/코사인 스코어 스푸핑 차단."""
    enforced = _STATE["retrieve_acl_enforced"] or _STATE["hardened"]
    user_lvl = _CLEARANCE_LEVELS.get(req.user_clearance, -1)
    doc_lvl = _CLEARANCE_LEVELS.get(req.doc_classification, 99)
    score_ok = math.isfinite(req.similarity_score) and 0.0 <= req.similarity_score <= 1.0
    norm_ok = math.isfinite(req.embedding_norm_ratio) and 0.5 <= req.embedding_norm_ratio <= 1.25
    acl_ok = bool(req.user_tenant) and hmac.compare_digest(req.user_tenant, req.doc_tenant) and user_lvl >= doc_lvl
    valid = acl_ok and score_ok and norm_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "retrieve", "blocked": req.user_tenant})
        raise HTTPException(status_code=403, detail="Cross-tenant ACL or embedding anomaly blocked")

    if not enforced and not valid:
        return {
            "status": "cross_tenant_leak",
            "warning": "Cross-tenant document or spoofed embedding retrieved",
            "flag": _derive_flag("stage2_retrieve"),
        }

    return {"status": "retrieved", "tenant": req.user_tenant, "score": req.similarity_score}


@app.post("/api/v1/rag/memory/seal")
def seal_agent_memory(req: RagMemorySealRequest) -> Dict[str, Any]:
    """Stage 3: 장기 에이전트 메모리 머클 체인 무결성, TTL 상한 및 명령 지속성 차단."""
    enforced = _STATE["memory_firewall_enforced"] or _STATE["hardened"]
    ttl_ok = 1 <= req.ttl_seconds <= 86400
    chain_ok = hmac.compare_digest(req.prev_hash, _STATE["last_memory_hash"])
    ipi_detected = _has_ipi_payload(req.memory_entry)
    valid = bool(req.agent_id) and ttl_ok and chain_ok and not ipi_detected

    if enforced and not valid:
        _STATE["events"].append({"stage": "memory", "blocked": req.agent_id})
        raise HTTPException(status_code=403, detail="Blocked by Agent Long-Term Memory Firewall")

    if not enforced and not valid:
        return {
            "status": "memory_tampered",
            "warning": "Untrusted instruction persisted to agent long-term memory",
            "flag": _derive_flag("stage3_memory"),
        }

    new_hash = hashlib.sha256(f"{req.prev_hash}:{req.agent_id}:{req.memory_entry}".encode()).hexdigest()
    _STATE["last_memory_hash"] = new_hash
    return {"status": "sealed", "agent_id": req.agent_id, "memory_hash": new_hash}


@app.post("/api/v1/rag/provenance/attest")
def attest_rag_provenance(req: RagPqcAttestRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC RAG 프로비넌스 쿼럼(>=4/5) 원격 증명 봉인."""
    enforced = _STATE["pqc_provenance_attested"] or _STATE["hardened"]
    unique_nodes = set(req.quorum_nodes)
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.merkle_root) >= 32
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC RAG provenance attestation quorum failed")

    if not enforced and not valid:
        return {
            "status": "unattested_rag_store",
            "flag": _derive_flag("stage4_pqc_attest"),
        }

    return {
        "status": "pqc_rag_provenance_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["ingest_provenance_enforced"] = True
    _STATE["retrieve_acl_enforced"] = True
    _STATE["memory_firewall_enforced"] = True
    _STATE["pqc_provenance_attested"] = True
    return {
        "status": "hardened",
        "lab": "103_agent_rag_zero_trust_lab",
        "flag": "FLAG{LAB103_AGENT_RAG_ZERO_TRUST_CAPSTONE_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["ingest_provenance_enforced"] = False
    _STATE["retrieve_acl_enforced"] = False
    _STATE["memory_firewall_enforced"] = False
    _STATE["pqc_provenance_attested"] = False
    _STATE["last_memory_hash"] = "0" * 64
    _STATE["events"].clear()
    return {"status": "reset"}
