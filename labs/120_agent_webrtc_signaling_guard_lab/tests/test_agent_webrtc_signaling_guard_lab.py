import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

_LAB_DIR = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("lab120_app_main", _LAB_DIR / "app" / "main.py")
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)
app = mod.app
client = TestClient(app)


def setup_function() -> None:
    client.post("/api/v1/reset")


def test_status_and_health() -> None:
    assert client.get("/health").status_code == 200
    st = client.get("/api/v1/status").json()
    assert st["hardened"] is False


def test_stage1_signaling_dtls_pinning_and_replay_guard() -> None:
    vuln = client.post(
        "/api/v1/rtc/signaling-guard",
        json={
            "signal_origin": "wss://evil.example",
            "dtls_fingerprint_sha256": "short",
            "srtp_required": False,
            "jti": "r-1",
            "signal_hmac": "forged",
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    sig_bad = mod.compute_signal_hmac("wss://evil.example", "rtc-jti-001")
    blocked_origin = client.post(
        "/api/v1/rtc/signaling-guard",
        json={
            "signal_origin": "wss://evil.example",
            "dtls_fingerprint_sha256": "a" * 64,
            "srtp_required": True,
            "jti": "rtc-jti-001",
            "signal_hmac": sig_bad,
        },
    )
    assert blocked_origin.status_code == 403

    sig_ok = mod.compute_signal_hmac("wss://signal.vhack.internal", "rtc-jti-002")
    ok = client.post(
        "/api/v1/rtc/signaling-guard",
        json={
            "signal_origin": "wss://signal.vhack.internal",
            "dtls_fingerprint_sha256": "b" * 64,
            "srtp_required": True,
            "jti": "rtc-jti-002",
            "signal_hmac": sig_ok,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "signaling_verified"

    replay_ws = client.post(
        "/api/v1/rtc/signaling-guard",
        json={
            "signal_origin": "wss://signal.vhack.internal",
            "dtls_fingerprint_sha256": "b" * 64,
            "srtp_required": True,
            "jti": " rtc-jti-002 ",
            "signal_hmac": sig_ok,
        },
    )
    assert replay_ws.status_code == 403


def test_stage2_ice_candidate_imds_ssrf_and_turns() -> None:
    vuln = client.post(
        "/api/v1/rtc/ice-guard",
        json={
            "candidate_ip": "169.254.169.254",
            "relay_scheme": "turn",
            "port": 3478,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    blocked_imds = client.post(
        "/api/v1/rtc/ice-guard",
        json={
            "candidate_ip": "169.254.169.254",
            "relay_scheme": "turns",
            "port": 5349,
        },
    )
    assert blocked_imds.status_code == 403

    ok = client.post(
        "/api/v1/rtc/ice-guard",
        json={
            "candidate_ip": "93.184.216.34",
            "relay_scheme": "turns",
            "port": 5349,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "ice_verified"


def test_stage3_rtc_hitl_gate_and_ctrl_block() -> None:
    vuln = client.post(
        "/api/v1/rtc/hitl-gate",
        json={
            "action_type": "open_datachannel_exec",
            "approver_id": "secops",
            "jti": "h-1",
            "approval_hmac": "bad",
            "kill_switch_armed": False,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    sig_ctrl = mod.compute_rtc_hitl_hmac("share_screen", "secops", "rtc-hitl-001")
    blocked_ctrl = client.post(
        "/api/v1/rtc/hitl-gate",
        json={
            "action_type": "share_screen",
            "approver_id": "secops\nadmin",
            "jti": "rtc-hitl-001",
            "approval_hmac": sig_ctrl,
            "kill_switch_armed": True,
        },
    )
    assert blocked_ctrl.status_code == 403

    sig_ok = mod.compute_rtc_hitl_hmac("bridge_external_peer", "secops", "rtc-hitl-002")
    ok = client.post(
        "/api/v1/rtc/hitl-gate",
        json={
            "action_type": "bridge_external_peer",
            "approver_id": "secops",
            "jti": "rtc-hitl-002",
            "approval_hmac": sig_ok,
            "kill_switch_armed": True,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "rtc_hitl_authorized"


def test_stage4_pqc_quorum_and_harden() -> None:
    vuln = client.post(
        "/api/v1/rtc/attest",
        json={
            "quorum_nodes": ["n1"],
            "kem_alg": "RSA-2048",
            "sig_alg": "ECDSA",
            "audit_merkle_root": "short",
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    h = client.post("/api/v1/harden").json()
    assert h["flag"] == "FLAG{LAB120_AGENT_RTC_GUARD_OK}"

    ok = client.post(
        "/api/v1/rtc/attest",
        json={
            "quorum_nodes": ["n1", "n2", "n3", "n4"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "audit_merkle_root": "e" * 64,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "pqc_rtc_quorum_sealed"
