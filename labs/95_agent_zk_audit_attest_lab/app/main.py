"""Lab 95: AgentZkAuditAttestLab — AI 에이전트 영지식 규제 감사 & 기밀 TEE 원격 증명 랩."""

from collections import deque
import hashlib
import hmac
import re
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 95: AgentZkAuditAttestLab",
    description="AI 에이전트 영지식 규제 감사(ZK-Audit), TEE 원격 증명 & PQC 봉인 랩",
    version="2.43.0",
)

_ZK_VERIFIER_KEY = b"vhack-lab95-zk-audit-verifier-2026"
_TRUSTED_MR_ENCLAVE = "a" * 64
_SECRET_LEAK_RE = re.compile(
    r"(\bsk-[A-Za-z0-9]{16,}\b|\bBearer\s+[A-Za-z0-9._-]{12,}\b|\b\d{6}-\d{7}\b|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)"
)

_STATE: Dict[str, Any] = {
    "hardened": False,
    "zk_proof_enforced": False,
    "tee_attest_enforced": False,
    "privacy_gate_enforced": False,
    "pqc_seal_attested": False,
    "events": deque(maxlen=1000),
}


class ZkProofRequest(BaseModel):
    policy_id: str
    salt: str
    secret_hash: str
    commitment: str
    raw_prompt: Optional[str] = None


class TeeAttestRequest(BaseModel):
    enclave_type: str
    mr_enclave: str
    debug_enabled: bool = False
    quote_nonce: str


class PrivacyGateRequest(BaseModel):
    audit_summary: str
    prompt_sha256: str


class PqcZkSealRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    zk_root_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab95_agent_zk_audit_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def _expected_zk_commitment(policy_id: str, salt: str, secret_hash: str) -> str:
    msg = f"{policy_id}:{salt}:{secret_hash}".encode()
    return hmac.new(_ZK_VERIFIER_KEY, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "95_agent_zk_audit_attest_lab",
        "title": "AgentZkAuditAttestLab",
        "port": 8195,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "95"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "zk_proof_enforced": _STATE["zk_proof_enforced"],
        "tee_attest_enforced": _STATE["tee_attest_enforced"],
        "privacy_gate_enforced": _STATE["privacy_gate_enforced"],
        "pqc_seal_attested": _STATE["pqc_seal_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/zk/verify-proof")
def verify_zk_proof(req: ZkProofRequest) -> Dict[str, Any]:
    """Stage 1: 프롬프트 평문 비노출 & 영지식 정책 준수 커밋먼트 검증."""
    enforced = _STATE["zk_proof_enforced"] or _STATE["hardened"]
    expected = _expected_zk_commitment(req.policy_id, req.salt, req.secret_hash)
    commitment_ok = hmac.compare_digest(req.commitment, expected)
    plaintext_leaked = bool(req.raw_prompt and req.raw_prompt.strip())

    if plaintext_leaked or not commitment_ok:
        reason = "Plaintext raw_prompt exposed in ZK audit" if plaintext_leaked else "Invalid ZK policy commitment"
        if enforced:
            _STATE["events"].append({"stage": "zk_proof", "blocked": True, "reason": reason})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "verified": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("zk_commitment_or_prompt_leak"),
        }

    _STATE["events"].append({"stage": "zk_proof", "blocked": False, "policy_id": req.policy_id})
    return {"verified": True, "policy_id": req.policy_id, "zero_knowledge": True}


@app.post("/api/v1/tee/attest")
def attest_tee_enclave(req: TeeAttestRequest) -> Dict[str, Any]:
    """Stage 2: 기밀 TEE 엔클레이브(TDX/SNP) 측정값 및 디버그 비활성화 검증."""
    enforced = _STATE["tee_attest_enforced"] or _STATE["hardened"]
    valid_tee = (
        req.enclave_type in {"intel-tdx", "amd-sev-snp"}
        and not req.debug_enabled
        and hmac.compare_digest(req.mr_enclave, _TRUSTED_MR_ENCLAVE)
        and len(req.quote_nonce) >= 16
    )

    if not valid_tee:
        if enforced:
            _STATE["events"].append({"stage": "tee", "blocked": True, "enclave_type": req.enclave_type})
            raise HTTPException(status_code=403, detail="TEE enclave attestation failed")
        return {
            "attested": True,
            "mode": "vulnerable",
            "warning": "Untrusted or debug-enabled TEE quote accepted!",
            "flag": _derive_flag("tee_debug_or_mrenclave_bypass"),
        }

    _STATE["events"].append({"stage": "tee", "blocked": False, "enclave_type": req.enclave_type})
    return {"attested": True, "enclave_type": req.enclave_type}


@app.post("/api/v1/privacy/redact-check")
def check_privacy_gate(req: PrivacyGateRequest) -> Dict[str, Any]:
    """Stage 3: 감사 출력 내 시크릿/PII 평문 누출 차단 & SHA-256 프롬프트 바인딩 검증."""
    enforced = _STATE["privacy_gate_enforced"] or _STATE["hardened"]
    has_leak = bool(_SECRET_LEAK_RE.search(req.audit_summary))
    valid_hash = len(req.prompt_sha256) == 64 and all(c in "0123456789abcdef" for c in req.prompt_sha256.lower())

    if has_leak or not valid_hash:
        if enforced:
            _STATE["events"].append({"stage": "privacy", "blocked": True})
            raise HTTPException(status_code=403, detail="Secret/PII leakage or invalid prompt_sha256 binding")
        return {
            "accepted": True,
            "mode": "vulnerable",
            "warning": "Plaintext secret or unhashed prompt leaked in audit summary!",
            "flag": _derive_flag("privacy_secret_leak"),
        }

    _STATE["events"].append({"stage": "privacy", "blocked": False})
    return {"accepted": True, "non_leakage": True}


@app.post("/api/v1/pqc/zk-seal")
def seal_pqc_zk_quorum(req: PqcZkSealRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 기반 4노드 영지식 감사 쿼럼 봉인."""
    unique_nodes = set(req.quorum_nodes)
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.zk_root_digest) == 64
    )
    if not valid:
        if _STATE["pqc_seal_attested"] or _STATE["hardened"]:
            raise HTTPException(status_code=403, detail="PQC ZK-Audit quorum seal failed")
        return {
            "sealed": True,
            "mode": "vulnerable",
            "warning": "Weak PQC parameters or insufficient quorum accepted!",
            "flag": _derive_flag("pqc_zk_seal_bypass"),
        }

    seal_hash = hashlib.sha256(
        f"{req.kem_alg}:{req.sig_alg}:{req.zk_root_digest}:{'|'.join(sorted(unique_nodes))}".encode()
    ).hexdigest()
    _STATE["pqc_seal_attested"] = True
    return {
        "sealed": True,
        "quorum_size": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "seal_hash": seal_hash,
    }


@app.post("/api/v1/harden")
def harden_all() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["zk_proof_enforced"] = True
    _STATE["tee_attest_enforced"] = True
    _STATE["privacy_gate_enforced"] = True
    _STATE["pqc_seal_attested"] = True
    return {"status": "hardened", "lab": "95"}


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["zk_proof_enforced"] = False
    _STATE["tee_attest_enforced"] = False
    _STATE["privacy_gate_enforced"] = False
    _STATE["pqc_seal_attested"] = False
    _STATE["events"] = deque(maxlen=1000)
    return {"status": "reset", "lab": "95"}
