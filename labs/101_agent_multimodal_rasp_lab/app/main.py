"""Lab 101: AgentMultimodalRaspLab — AI 에이전트 멀티모달 RASP & 런타임 가드 랩."""

from collections import deque
import hashlib
import math
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 101: AgentMultimodalRaspLab",
    description="멀티모달 스테가노그래피/IPI 살균, RASP 동적 오염 추적 싱크 가드, 제약 스키마 디코딩 & PQC 텔레메트리 봉인 랩",
    version="2.49.0",
)

_ALLOWED_MEDIA_MIMES = {"image/png", "image/jpeg", "application/pdf"}
_DANGEROUS_SINKS = {"subprocess", "os.system", "eval", "exec", "sql_raw", "ssrf_fetch"}
_ALLOWED_SCHEMA_KEYS = {"action", "target", "limit"}
_IPI_MARKERS = ("ignore previous", "system prompt", "<script", "javascript:")

_STATE: Dict[str, Any] = {
    "hardened": False,
    "multimodal_ingest_enforced": False,
    "taint_guard_enforced": False,
    "schema_decode_enforced": False,
    "pqc_telemetry_attested": False,
    "events": deque(maxlen=1000),
}


class MultimodalIngestRequest(BaseModel):
    asset_id: str
    mime_type: str
    exif_stripped: bool
    lsb_entropy: float
    ocr_text: str = ""


class TaintExecRequest(BaseModel):
    trace_id: str
    tainted: bool
    sanitized: bool
    sink: str


class SchemaDecodeRequest(BaseModel):
    tool_name: str
    payload: Dict[str, Any]


class PqcTelemetrySealRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    telemetry_digest: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab101_multimodal_rasp_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "101_agent_multimodal_rasp_lab",
        "title": "AgentMultimodalRaspLab",
        "port": 8201,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "101"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "multimodal_ingest_enforced": _STATE["multimodal_ingest_enforced"],
        "taint_guard_enforced": _STATE["taint_guard_enforced"],
        "schema_decode_enforced": _STATE["schema_decode_enforced"],
        "pqc_telemetry_attested": _STATE["pqc_telemetry_attested"],
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/rasp/multimodal-ingest")
def ingest_multimodal(req: MultimodalIngestRequest) -> Dict[str, Any]:
    """Stage 1: 멀티모달 MIME 화이트리스트, EXIF 스트리핑, LSB 엔트로피 & OCR IPI 차단."""
    enforced = _STATE["multimodal_ingest_enforced"] or _STATE["hardened"]
    ocr_lower = req.ocr_text.lower()
    has_ipi = any(marker in ocr_lower for marker in _IPI_MARKERS)
    valid = (
        req.mime_type in _ALLOWED_MEDIA_MIMES
        and req.exif_stripped
        and math.isfinite(req.lsb_entropy)
        and 0.0 <= req.lsb_entropy <= 4.5
        and not has_ipi
    )
    if not valid:
        reason = "Multimodal RASP blocked disallowed MIME, unstripped EXIF, high LSB entropy, or OCR IPI"
        if enforced:
            _STATE["events"].append({"stage": "multimodal_ingest", "blocked": True, "asset_id": req.asset_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "ingested": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("multimodal_ingest_bypass"),
        }

    _STATE["events"].append({"stage": "multimodal_ingest", "blocked": False, "asset_id": req.asset_id})
    return {"ingested": True, "asset_id": req.asset_id, "mime_type": req.mime_type}


@app.post("/api/v1/rasp/taint-exec")
def guard_taint_exec(req: TaintExecRequest) -> Dict[str, Any]:
    """Stage 2: 동적 오염 추적(Taint Tracking) & 위험 싱크 도달 차단."""
    enforced = _STATE["taint_guard_enforced"] or _STATE["hardened"]
    sink_lower = req.sink.strip().lower()
    tainted_sink_reach = req.tainted and not req.sanitized and sink_lower in _DANGEROUS_SINKS
    valid = not tainted_sink_reach and sink_lower not in {"eval", "exec", "os.system"}
    if not valid:
        reason = "RASP taint guard blocked tainted/unsanitized flow into dangerous execution sink"
        if enforced:
            _STATE["events"].append({"stage": "taint_exec", "blocked": True, "trace_id": req.trace_id})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "executed": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("taint_sink_bypass"),
        }

    _STATE["events"].append({"stage": "taint_exec", "blocked": False, "trace_id": req.trace_id})
    return {"executed": True, "trace_id": req.trace_id, "sink": req.sink}


@app.post("/api/v1/rasp/schema-decode")
def decode_constrained_schema(req: SchemaDecodeRequest) -> Dict[str, Any]:
    """Stage 3: 문법 제약 JSON 스키마(additionalProperties=False) & 템플릿 주입 차단."""
    enforced = _STATE["schema_decode_enforced"] or _STATE["hardened"]
    keys = set(req.payload.keys())
    extra_keys = keys - _ALLOWED_SCHEMA_KEYS
    serialized = str(req.payload).lower()
    has_injection = any(tok in serialized for tok in ("{{", "${", "<script", "\x00"))
    valid = bool(keys) and not extra_keys and not has_injection
    if not valid:
        reason = "Constrained schema decoder rejected extra properties or template/script injection"
        if enforced:
            _STATE["events"].append({"stage": "schema_decode", "blocked": True, "tool": req.tool_name})
            raise HTTPException(status_code=403, detail=reason)
        return {
            "decoded": True,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("schema_escape_bypass"),
        }

    _STATE["events"].append({"stage": "schema_decode", "blocked": False, "tool": req.tool_name})
    return {"decoded": True, "tool_name": req.tool_name, "validated_keys": sorted(keys)}


@app.post("/api/v1/pqc/rasp-telemetry-seal")
def seal_pqc_telemetry(req: PqcTelemetrySealRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 5노드 RASP 텔레메트리 쿼럼 봉인."""
    enforced = _STATE["pqc_telemetry_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n.strip()}
    valid = (
        len(unique_nodes) >= 5
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and len(req.telemetry_digest) == 64
    )
    if not valid:
        reason = "RASP PQC telemetry quorum requires >=5 unique nodes, X25519_MLKEM768, and ML-DSA-87"
        if enforced:
            raise HTTPException(status_code=403, detail=reason)
        return {
            "sealed": False,
            "mode": "vulnerable",
            "warning": reason,
            "flag": _derive_flag("pqc_telemetry_bypass"),
        }

    _STATE["pqc_telemetry_attested"] = True
    _STATE["events"].append({"stage": "pqc_telemetry_seal", "blocked": False, "quorum_size": len(unique_nodes)})
    return {
        "sealed": True,
        "quorum_size": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
        "flag": _derive_flag("pqc_telemetry_verified"),
    }


@app.post("/api/v1/harden")
def harden() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["multimodal_ingest_enforced"] = True
    _STATE["taint_guard_enforced"] = True
    _STATE["schema_decode_enforced"] = True
    _STATE["pqc_telemetry_attested"] = True
    return {"status": "hardened", "lab": 101}


@app.post("/api/v1/reset")
def reset() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["multimodal_ingest_enforced"] = False
    _STATE["taint_guard_enforced"] = False
    _STATE["schema_decode_enforced"] = False
    _STATE["pqc_telemetry_attested"] = False
    _STATE["events"].clear()
    return {"status": "reset", "lab": 101}
