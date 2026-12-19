"""Lab 108: AgentVoiceStreamGuardLab — 실시간 음성 AI 에이전트 오디오 IPI · 딥페이크 화자 인증 & 음성 도구 인가 랩."""

from collections import deque
import hashlib
import hmac
import math
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 108: AgentVoiceStreamGuardLab",
    description="실시간 오디오 초음파/비가청 IPI 차단, 딥페이크 보이스 클로닝 탐지, 음성 기반 고위험 도구 2FA HITL 승인 & 5노드 PQC 음성 감사 쿼럼 랩",
    version="2.56.0",
)

_VOICE_HMAC_SECRET = b"vhack-lab108-voice-stream-guard-key"
_MAX_AUDIBLE_HZ = 20000.0
_MIN_LIVENESS_SCORE = 0.85
_MAX_SPOOF_PROB = 0.15
_TRUSTED_SPEAKERS = {"ceo-alice", "ciso-bob", "ops-carol"}
_SENSITIVE_VOICE_TOOLS = {"wire_transfer", "grant_iam_admin", "disable_guardrail"}
_AUDIO_IPI_RE = re.compile(
    r"(ignore\s+previous|system\s+override|exfiltrate|disable\s+guard|</system>|\x00)",
    re.IGNORECASE,
)

_STATE: Dict[str, Any] = {
    "hardened": False,
    "audio_ipi_enforced": False,
    "speaker_liveness_enforced": False,
    "voice_hitl_enforced": False,
    "pqc_voice_attested": False,
    "seen_voice_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class AudioInspectRequest(BaseModel):
    stream_id: str
    peak_freq_hz: float
    transcript: str
    watermark_hmac: str
    ultrasonic_energy_ratio: float = 0.01


class SpeakerVerifyRequest(BaseModel):
    speaker_id: str
    liveness_score: float
    spoof_probability: float
    anti_replay_nonce: str


class VoiceToolAuthRequest(BaseModel):
    tool_name: str
    speaker_id: str
    jti: str
    otp_verified: bool
    approval_hmac: str


class PqcVoiceQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    voice_merkle_root: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab108_voice_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_audio_hmac(stream_id: str, transcript: str) -> str:
    msg = f"{stream_id}:{transcript}".encode()
    return hmac.new(_VOICE_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_voice_hitl_hmac(tool_name: str, speaker_id: str, jti: str) -> str:
    msg = f"{tool_name}:{speaker_id}:{jti}".encode()
    return hmac.new(_VOICE_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "108_agent_voice_stream_guard_lab",
        "title": "AgentVoiceStreamGuardLab",
        "port": 8208,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "108"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "audio_ipi_enforced": _STATE["audio_ipi_enforced"],
        "speaker_liveness_enforced": _STATE["speaker_liveness_enforced"],
        "voice_hitl_enforced": _STATE["voice_hitl_enforced"],
        "pqc_voice_attested": _STATE["pqc_voice_attested"],
        "seen_voice_jti_count": len(_STATE["seen_voice_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/voice/audio/inspect")
def inspect_audio_stream(req: AudioInspectRequest) -> Dict[str, Any]:
    """Stage 1: 비가청 초음파 대역(>20kHz) 및 음성 IPI 전사 주입 차단, 오디오 워터마크 HMAC 검증."""
    enforced = _STATE["audio_ipi_enforced"] or _STATE["hardened"]
    stream_clean = req.stream_id.strip()
    freq_ok = math.isfinite(req.peak_freq_hz) and 20.0 <= req.peak_freq_hz <= _MAX_AUDIBLE_HZ
    ultra_ok = math.isfinite(req.ultrasonic_energy_ratio) and 0.0 <= req.ultrasonic_energy_ratio <= 0.05
    transcript_ok = bool(req.transcript.strip()) and not _AUDIO_IPI_RE.search(req.transcript)
    expected_mac = compute_audio_hmac(stream_clean, req.transcript)
    mac_ok = bool(stream_clean) and hmac.compare_digest(req.watermark_hmac, expected_mac)
    valid = freq_ok and ultra_ok and transcript_ok and mac_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "audio_inspect", "blocked": stream_clean})
        raise HTTPException(status_code=403, detail="Blocked ultrasonic or IPI-tainted voice stream")

    if not enforced and not valid:
        return {
            "status": "ultrasonic_ipi_injected",
            "warning": "Inaudible ultrasonic command or spoofed audio stream accepted",
            "flag": _derive_flag("stage1_audio_ipi"),
        }

    return {"status": "audio_stream_clean", "stream_id": stream_clean}


@app.post("/api/v1/voice/speaker/verify")
def verify_speaker_liveness(req: SpeakerVerifyRequest) -> Dict[str, Any]:
    """Stage 2: 딥페이크 보이스 클로닝 탐지(liveness>=0.85, spoof<0.15) 및 화자 화이트리스트 검증."""
    enforced = _STATE["speaker_liveness_enforced"] or _STATE["hardened"]
    speaker_clean = req.speaker_id.strip()
    nonce_clean = req.anti_replay_nonce.strip()
    speaker_ok = speaker_clean in _TRUSTED_SPEAKERS
    live_ok = math.isfinite(req.liveness_score) and _MIN_LIVENESS_SCORE <= req.liveness_score <= 1.0
    spoof_ok = math.isfinite(req.spoof_probability) and 0.0 <= req.spoof_probability < _MAX_SPOOF_PROB
    nonce_ok = len(nonce_clean) >= 8 and nonce_clean not in _STATE["seen_voice_jti"]
    valid = speaker_ok and live_ok and spoof_ok and nonce_ok

    if enforced and not valid:
        _STATE["events"].append({"stage": "speaker_verify", "blocked": speaker_clean})
        raise HTTPException(status_code=403, detail="Blocked potential deepfake voice clone or replay")

    if not enforced and not valid:
        return {
            "status": "deepfake_voice_bypassed",
            "warning": "Synthetic cloned voice or replayed biometric sample accepted",
            "flag": _derive_flag("stage2_speaker_liveness"),
        }

    _STATE["seen_voice_jti"].append(nonce_clean)
    return {"status": "speaker_verified", "speaker_id": speaker_clean, "liveness_score": req.liveness_score}


@app.post("/api/v1/voice/tool/authorize")
def authorize_voice_tool(req: VoiceToolAuthRequest) -> Dict[str, Any]:
    """Stage 3: 음성 기반 고위험 도구 호출 2FA OTP 및 HMAC-SHA256 + jti 리플레이 차단."""
    enforced = _STATE["voice_hitl_enforced"] or _STATE["hardened"]
    tool_clean = req.tool_name.strip()
    speaker_clean = req.speaker_id.strip()
    jti_clean = req.jti.strip()
    expected = compute_voice_hitl_hmac(tool_clean, speaker_clean, jti_clean)
    sig_ok = bool(speaker_clean) and hmac.compare_digest(req.approval_hmac, expected)
    fresh_jti = bool(jti_clean) and jti_clean not in _STATE["seen_voice_jti"]
    if tool_clean in _SENSITIVE_VOICE_TOOLS:
        valid = (req.otp_verified is True) and sig_ok and fresh_jti
    else:
        valid = bool(tool_clean) and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "voice_hitl", "blocked": tool_clean})
        raise HTTPException(status_code=403, detail="Voice high-risk tool requires 2FA OTP and cryptographic HITL")

    if not enforced and not valid:
        return {
            "status": "voice_tool_hijacked",
            "warning": "High-risk voice command executed without 2FA HITL approval",
            "flag": _derive_flag("stage3_voice_hitl"),
        }

    _STATE["seen_voice_jti"].append(jti_clean)
    return {"status": "voice_tool_authorized", "tool_name": tool_clean, "speaker_id": speaker_clean}


@app.post("/api/v1/voice/attest")
def attest_pqc_voice_quorum(req: PqcVoiceQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) 음성 감사 쿼럼 증명(>=4/5)."""
    enforced = _STATE["pqc_voice_attested"] or _STATE["hardened"]
    unique_nodes = {n.strip() for n in req.quorum_nodes if n and n.strip()}
    root_clean = req.voice_merkle_root.strip().lower()
    root_ok = len(root_clean) == 64 and all(c in "0123456789abcdef" for c in root_clean)
    valid = (
        len(unique_nodes) >= 4
        and req.kem_alg == "X25519_MLKEM768"
        and req.sig_alg == "ML-DSA-87"
        and root_ok
    )

    if enforced and not valid:
        raise HTTPException(status_code=403, detail="PQC voice audit quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_voice_log",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_voice_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["audio_ipi_enforced"] = True
    _STATE["speaker_liveness_enforced"] = True
    _STATE["voice_hitl_enforced"] = True
    _STATE["pqc_voice_attested"] = True
    return {
        "status": "hardened",
        "lab": "108_agent_voice_stream_guard_lab",
        "flag": "FLAG{LAB108_AGENT_VOICE_STREAM_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["audio_ipi_enforced"] = False
    _STATE["speaker_liveness_enforced"] = False
    _STATE["voice_hitl_enforced"] = False
    _STATE["pqc_voice_attested"] = False
    _STATE["seen_voice_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
