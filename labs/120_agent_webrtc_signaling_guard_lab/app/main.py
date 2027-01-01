"""Lab 120: AgentWebRtcSignalingGuardLab — 에이전트 WebRTC 시그널링 DTLS 핀닝 · ICE SSRF & HITL 방어 랩."""

from collections import deque
import hashlib
import hmac
import ipaddress
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 120: AgentWebRtcSignalingGuardLab",
    description="실시간 WebRTC/P2P 에이전트 SDP 시그널링 DTLS-SRTP 지문 핀닝, ICE 사설망·IMDS SSRF 차단, HITL Kill-Switch & 5노드 PQC 쿼럼 랩",
    version="2.68.0",
)

_SIGNAL_HMAC_SECRET = b"vhack-lab120-webrtc-signal-key"
_HITL_RTC_SECRET = b"vhack-lab120-webrtc-hitl-key"
_ALLOWED_ORIGINS = {"wss://signal.vhack.internal", "wss://rtc.vhack.local"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_STATE: Dict[str, Any] = {
    "hardened": False,
    "signaling_guard_enforced": False,
    "ice_guard_enforced": False,
    "rtc_hitl_enforced": False,
    "pqc_rtc_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class RtcSignalingGuardRequest(BaseModel):
    signal_origin: str
    dtls_fingerprint_sha256: str
    srtp_required: bool
    jti: str
    signal_hmac: str


class IceCandidateGuardRequest(BaseModel):
    candidate_ip: str
    relay_scheme: str
    port: int


class RtcHitlGateRequest(BaseModel):
    action_type: str
    approver_id: str
    jti: str
    approval_hmac: str
    kill_switch_armed: bool = True


class PqcRtcQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab120_agent_rtc_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_signal_hmac(signal_origin: str, jti: str) -> str:
    msg = f"{signal_origin}:{jti}".encode()
    return hmac.new(_SIGNAL_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_rtc_hitl_hmac(action_type: str, approver_id: str, jti: str) -> str:
    msg = f"{action_type}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_RTC_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "120_agent_webrtc_signaling_guard_lab",
        "title": "AgentWebRtcSignalingGuardLab",
        "port": 8220,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "120"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "signaling_guard_enforced": _STATE["signaling_guard_enforced"],
        "ice_guard_enforced": _STATE["ice_guard_enforced"],
        "rtc_hitl_enforced": _STATE["rtc_hitl_enforced"],
        "pqc_rtc_attested": _STATE["pqc_rtc_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/rtc/signaling-guard")
def guard_rtc_signaling(req: RtcSignalingGuardRequest) -> Dict[str, Any]:
    """Stage 1: 시그널링 오리진 화이트리스트, DTLS-SRTP 지문 핀닝(64자 SHA-256) & HMAC/JTI 검증."""
    enforced = _STATE["signaling_guard_enforced"] or _STATE["hardened"]
    origin_clean = req.signal_origin.strip().lower()
    fp_clean = req.dtls_fingerprint_sha256.strip().lower()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.signal_origin) or _has_ctrl(req.dtls_fingerprint_sha256) or _has_ctrl(req.jti))
    expected_mac = compute_signal_hmac(origin_clean, jti_clean)
    mac_ok = bool(origin_clean) and hmac.compare_digest(req.signal_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = (
        ctrl_ok
        and (origin_clean in _ALLOWED_ORIGINS)
        and bool(_SHA256_RE.match(fp_clean))
        and (req.srtp_required is True)
        and mac_ok
        and fresh_jti
    )

    if enforced and not valid:
        _STATE["events"].append({"stage": "signaling_guard", "blocked": origin_clean})
        raise HTTPException(status_code=403, detail="Blocked untrusted WebRTC signaling origin, unpinned DTLS fingerprint, or disabled SRTP")

    if not enforced and not valid:
        return {
            "status": "signaling_hijacked",
            "warning": "Unverified WebRTC SDP signaling accepted without DTLS-SRTP fingerprint pinning",
            "flag": _derive_flag("stage1_signaling_guard"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "signaling_verified", "signal_origin": origin_clean}


@app.post("/api/v1/rtc/ice-guard")
def guard_ice_candidate(req: IceCandidateGuardRequest) -> Dict[str, Any]:
    """Stage 2: ICE 후보 사설망·루프백·IMDS SSRF 차단 및 turns: TLS 릴레이 강제."""
    enforced = _STATE["ice_guard_enforced"] or _STATE["hardened"]
    ip_clean = req.candidate_ip.strip()
    scheme_clean = req.relay_scheme.strip().lower()
    ctrl_ok = not (_has_ctrl(req.candidate_ip) or _has_ctrl(req.relay_scheme))
    ip_ok = False
    try:
        addr = ipaddress.ip_address(ip_clean)
        ip_ok = addr.is_global and not (
            addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved
        )
    except ValueError:
        ip_ok = False
    valid = ctrl_ok and ip_ok and (scheme_clean == "turns") and (1024 <= req.port <= 65535)

    if enforced and not valid:
        _STATE["events"].append({"stage": "ice_guard", "blocked": ip_clean})
        raise HTTPException(status_code=403, detail="Blocked private/IMDS ICE candidate SSRF or plaintext non-turns relay")

    if not enforced and not valid:
        return {
            "status": "ice_ssrf_bypassed",
            "warning": "ICE candidate probed internal private CIDR or IMDS metadata endpoint",
            "flag": _derive_flag("stage2_ice_guard"),
        }

    return {"status": "ice_verified", "candidate_ip": ip_clean, "relay_scheme": scheme_clean}


@app.post("/api/v1/rtc/hitl-gate")
def authorize_rtc_hitl_gate(req: RtcHitlGateRequest) -> Dict[str, Any]:
    """Stage 3: 화면공유·데이터채널 실행·외부 피어 브리지 HITL HMAC-SHA256 + Kill-Switch 게이트."""
    enforced = _STATE["rtc_hitl_enforced"] or _STATE["hardened"]
    action_clean = req.action_type.strip().lower()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.action_type) or _has_ctrl(req.approver_id) or _has_ctrl(req.jti))
    action_ok = action_clean in {"share_screen", "open_datachannel_exec", "bridge_external_peer"}
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_rtc_hitl_hmac(action_clean, approver_clean, jti_clean)
    sig_ok = bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    valid = ctrl_ok and action_ok and fresh_jti and sig_ok and (req.kill_switch_armed is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "rtc_hitl_gate", "blocked": action_clean})
        raise HTTPException(status_code=403, detail="WebRTC HITL signature or kill-switch check failed")

    if not enforced and not valid:
        return {
            "status": "rtc_hitl_bypassed",
            "warning": "High-risk WebRTC media or DataChannel action executed without HITL approval",
            "flag": _derive_flag("stage3_rtc_hitl"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "rtc_hitl_authorized", "action_type": action_clean}


@app.post("/api/v1/rtc/attest")
def attest_pqc_rtc_quorum(req: PqcRtcQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) WebRTC 감사 원장 증명(>=4/5)."""
    enforced = _STATE["pqc_rtc_attested"] or _STATE["hardened"]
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
        raise HTTPException(status_code=403, detail="PQC WebRTC signaling quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_rtc_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_rtc_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["signaling_guard_enforced"] = True
    _STATE["ice_guard_enforced"] = True
    _STATE["rtc_hitl_enforced"] = True
    _STATE["pqc_rtc_attested"] = True
    return {
        "status": "hardened",
        "lab": "120_agent_webrtc_signaling_guard_lab",
        "flag": "FLAG{LAB120_AGENT_RTC_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["signaling_guard_enforced"] = False
    _STATE["ice_guard_enforced"] = False
    _STATE["rtc_hitl_enforced"] = False
    _STATE["pqc_rtc_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
