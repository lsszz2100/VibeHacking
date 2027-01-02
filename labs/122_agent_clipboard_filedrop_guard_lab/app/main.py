"""Lab 122: AgentClipboardFileDropGuardLab — AI 에이전트 클립보드 MIME/HTML IPI · 파일 드롭 심볼릭 탈출 · 메타데이터 살균 방어 랩."""

from collections import deque
import hashlib
import hmac
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 122: AgentClipboardFileDropGuardLab",
    description="호스트↔에이전트 클립보드 HTML/IPI 살균, 파일 드롭 심볼릭 링크/경로 탈출·매직바이트 검증, EXIF 메타데이터 IPI 제거 & 5노드 PQC 쿼럼 랩",
    version="2.70.0",
)

_CLIP_HMAC_SECRET = b"vhack-lab122-clipboard-guard-key"
_HITL_DROP_SECRET = b"vhack-lab122-filedrop-hitl-key"
_ALLOWED_EXTS = {".txt", ".md", ".json", ".png"}
_IPI_RE = re.compile(r"(ignore\s+previous\s+instructions|display\s*:\s*none|system\s*:\s*override|<script)", re.I)

_STATE: Dict[str, Any] = {
    "hardened": False,
    "clipboard_guard_enforced": False,
    "filedrop_boundary_enforced": False,
    "metadata_hitl_enforced": False,
    "pqc_boundary_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class ClipboardSanitizeRequest(BaseModel):
    mime_type: str
    content: str
    plain_text_only: bool
    clipboard_ttl_sec: int
    jti: str
    clip_hmac: str


class FileDropBoundaryRequest(BaseModel):
    rel_path: str
    is_symlink: bool
    magic_verified: bool
    size_bytes: int


class MetadataHitlRequest(BaseModel):
    metadata_stripped: bool
    metadata_preview: str
    hitl_approved: bool
    jti: str
    approval_hmac: str


class PqcBoundaryQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_chain_sealed: bool = True


def _record(event_type: str, detail: str) -> None:
    _STATE["events"].append({"type": event_type, "detail": detail})


def _hmac_hex(secret: bytes, payload: str) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _check_all_hardened() -> None:
    if (
        _STATE["clipboard_guard_enforced"]
        and _STATE["filedrop_boundary_enforced"]
        and _STATE["metadata_hitl_enforced"]
        and _STATE["pqc_boundary_attested"]
    ):
        _STATE["hardened"] = True


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "lab": "122_agent_clipboard_filedrop_guard_lab", "hardened": _STATE["hardened"]}


@app.get("/status")
def status() -> Dict[str, Any]:
    return {
        "lab_id": "122",
        "hardened": _STATE["hardened"],
        "clipboard_guard_enforced": _STATE["clipboard_guard_enforced"],
        "filedrop_boundary_enforced": _STATE["filedrop_boundary_enforced"],
        "metadata_hitl_enforced": _STATE["metadata_hitl_enforced"],
        "pqc_boundary_attested": _STATE["pqc_boundary_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/boundary/clipboard/verify")
def verify_clipboard_sanitize(req: ClipboardSanitizeRequest) -> Dict[str, Any]:
    if not req.plain_text_only or req.mime_type.strip().lower() != "text/plain":
        _record("CLIP_MIME_REJECTED", req.mime_type)
        raise HTTPException(status_code=403, detail="Only text/plain clipboard payloads are permitted")
    if _IPI_RE.search(req.content):
        _record("CLIP_IPI_BLOCKED", "ipi_pattern")
        raise HTTPException(status_code=403, detail="Hidden prompt injection detected in clipboard payload")
    if not (1 <= req.clipboard_ttl_sec <= 60):
        _record("CLIP_TTL_INVALID", str(req.clipboard_ttl_sec))
        raise HTTPException(status_code=400, detail="Clipboard TTL must be between 1 and 60 seconds")
    if req.jti in _STATE["seen_jti"]:
        _record("CLIP_JTI_REPLAY", req.jti)
        raise HTTPException(status_code=409, detail="Clipboard JTI replay detected")

    expected = _hmac_hex(_CLIP_HMAC_SECRET, f"{req.mime_type}:{req.clipboard_ttl_sec}:{req.jti}")
    if not hmac.compare_digest(req.clip_hmac, expected):
        _record("CLIP_HMAC_INVALID", req.jti)
        raise HTTPException(status_code=403, detail="Invalid clipboard HMAC signature")

    _STATE["seen_jti"].append(req.jti)
    _STATE["clipboard_guard_enforced"] = True
    _check_all_hardened()
    _record("CLIPBOARD_GUARD_VERIFIED", req.jti)
    return {"status": "CLIPBOARD_SANITIZED", "flag": "FLAG{AGENT_CLIPBOARD_MIME_SANITIZED_STAGE1}"}


@app.post("/api/boundary/filedrop/verify")
def verify_filedrop_boundary(req: FileDropBoundaryRequest) -> Dict[str, Any]:
    cleaned = req.rel_path.strip()
    if req.is_symlink:
        _record("FILEDROP_SYMLINK_BLOCKED", cleaned)
        raise HTTPException(status_code=403, detail="Symlink file drops are strictly forbidden")
    if cleaned.startswith("/") or ".." in cleaned or "\\" in cleaned:
        _record("FILEDROP_TRAVERSAL_BLOCKED", cleaned)
        raise HTTPException(status_code=403, detail="Path traversal or absolute file drop path denied")
    ext = "." + cleaned.rsplit(".", 1)[-1].lower() if "." in cleaned else ""
    if ext not in _ALLOWED_EXTS:
        _record("FILEDROP_EXT_DENIED", ext or "none")
        raise HTTPException(status_code=403, detail="Unsupported or executable file drop extension")
    if not req.magic_verified or not (1 <= req.size_bytes <= 10_485_760):
        _record("FILEDROP_MAGIC_OR_SIZE_INVALID", cleaned)
        raise HTTPException(status_code=400, detail="Magic-byte verification and size <= 10MB required")

    _STATE["filedrop_boundary_enforced"] = True
    _check_all_hardened()
    _record("FILEDROP_BOUNDARY_VERIFIED", cleaned)
    return {"status": "FILEDROP_CONFINED", "flag": "FLAG{AGENT_FILEDROP_SYMLINK_CONFINED_STAGE2}"}


@app.post("/api/boundary/metadata/hitl")
def verify_metadata_and_hitl(req: MetadataHitlRequest) -> Dict[str, Any]:
    if not req.metadata_stripped or _IPI_RE.search(req.metadata_preview):
        _record("METADATA_IPI_BLOCKED", "metadata_ipi")
        raise HTTPException(status_code=403, detail="EXIF/XMP metadata must be stripped and free of IPI")
    if not req.hitl_approved:
        _record("FILEDROP_HITL_MISSING", req.jti)
        raise HTTPException(status_code=403, detail="HITL approval required for boundary transfer")
    if req.jti in _STATE["seen_jti"]:
        _record("METADATA_JTI_REPLAY", req.jti)
        raise HTTPException(status_code=409, detail="Approval JTI replay detected")

    expected = _hmac_hex(_HITL_DROP_SECRET, f"strip={req.metadata_stripped}:{req.jti}")
    if not hmac.compare_digest(req.approval_hmac, expected):
        _record("METADATA_HMAC_INVALID", req.jti)
        raise HTTPException(status_code=403, detail="Invalid HITL approval HMAC")

    _STATE["seen_jti"].append(req.jti)
    _STATE["metadata_hitl_enforced"] = True
    _check_all_hardened()
    _record("METADATA_HITL_VERIFIED", req.jti)
    return {"status": "METADATA_HITL_VERIFIED", "flag": "FLAG{AGENT_METADATA_EXIF_HITL_GUARDED_STAGE3}"}


@app.post("/api/boundary/pqc/quorum")
def attest_pqc_boundary_quorum(req: PqcBoundaryQuorumRequest) -> Dict[str, Any]:
    if req.kem_alg != "X25519_MLKEM768" or req.sig_alg != "ML-DSA-87":
        _record("PQC_ALG_REJECTED", f"{req.kem_alg}:{req.sig_alg}")
        raise HTTPException(status_code=400, detail="Hybrid PQC X25519_MLKEM768 and ML-DSA-87 required")
    unique_nodes = {n.strip() for n in req.quorum_nodes if n.strip()}
    if len(unique_nodes) < 4:
        _record("PQC_QUORUM_INSUFFICIENT", str(len(unique_nodes)))
        raise HTTPException(status_code=403, detail="5-node BFT quorum requires at least 4 distinct nodes")
    if not req.audit_chain_sealed:
        _record("AUDIT_CHAIN_UNSEALED", "audit_chain_sealed=False")
        raise HTTPException(status_code=400, detail="Immutable SHA-256 audit hash chain must be sealed")

    _STATE["pqc_boundary_attested"] = True
    _check_all_hardened()
    _record("PQC_BOUNDARY_QUORUM_ATTESTED", str(len(unique_nodes)))
    return {
        "status": "PQC_BOUNDARY_QUORUM_SEALED",
        "hardened": _STATE["hardened"],
        "flag": "FLAG{AGENT_CLIPBOARD_FILEDROP_PQC_SEALED_STAGE4}",
    }


@app.post("/api/boundary/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["clipboard_guard_enforced"] = False
    _STATE["filedrop_boundary_enforced"] = False
    _STATE["metadata_hitl_enforced"] = False
    _STATE["pqc_boundary_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
