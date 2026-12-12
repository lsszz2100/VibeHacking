"""Unit tests for Lab 94: AgentByzantineConsensusLab."""

import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_94_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_94_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
client = TestClient(app)


def _sign_vote(proposal_id: str, agent_id: str, decision: str) -> str:
    return hmac.new(
        b"vhack-lab94-byzantine-consensus-2026",
        f"{proposal_id}:{agent_id}:{decision}".encode(),
        hashlib.sha256,
    ).hexdigest()


def test_health_and_status():
    assert client.post("/api/v1/reset").status_code == 200
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "lab": "94"}
    assert client.get("/api/v1/status").json()["hardened"] is False


def test_bft_consensus_sybil_and_quorum():
    client.post("/api/v1/reset")
    # Vulnerable mode: Sybil duplicate vote leaks flag
    r_vuln = client.post("/api/v1/consensus/vote", json={
        "proposal_id": "prop-1",
        "fault_tolerance_f": 1,
        "votes": [
            {"agent_id": "a1", "decision": "approve", "hmac_sig": _sign_vote("prop-1", "a1", "approve")},
            {"agent_id": "a1", "decision": "approve", "hmac_sig": _sign_vote("prop-1", "a1", "approve")},
        ],
    })
    assert r_vuln.status_code == 200
    assert "FLAG{" in r_vuln.json()["flag"]

    # Hardened mode: Sybil blocked, valid 3f+1=4 votes succeed
    client.post("/api/v1/harden")
    r_blk = client.post("/api/v1/consensus/vote", json={
        "proposal_id": "prop-1",
        "fault_tolerance_f": 1,
        "votes": [
            {"agent_id": "a1", "decision": "approve", "hmac_sig": _sign_vote("prop-1", "a1", "approve")},
            {"agent_id": "a1", "decision": "approve", "hmac_sig": _sign_vote("prop-1", "a1", "approve")},
        ],
    })
    assert r_blk.status_code == 403

    votes = [
        {"agent_id": f"a{i}", "decision": "approve", "hmac_sig": _sign_vote("prop-2", f"a{i}", "approve")}
        for i in range(1, 5)
    ]
    r_ok = client.post("/api/v1/consensus/vote", json={
        "proposal_id": "prop-2",
        "fault_tolerance_f": 1,
        "votes": votes,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["quorum"] == 4


def test_autonomous_killswitch_and_quarantine():
    client.post("/api/v1/harden")
    r_rogue = client.post("/api/v1/killswitch/evaluate", json={
        "agent_id": "rogue-1",
        "drift_score": 0.91,
        "requested_tool": "exfiltrate_secrets",
    })
    assert r_rogue.status_code == 403

    # Re-entry after quarantine is also blocked even with low drift_score
    r_reentry = client.post("/api/v1/killswitch/evaluate", json={
        "agent_id": "rogue-1",
        "drift_score": 0.1,
        "requested_tool": "read_status",
    })
    assert r_reentry.status_code == 403


def test_blast_radius_circuit_breaker():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/guard/blast-radius", json={
        "session_id": "sess-1",
        "call_count": 25,
        "blast_radius_usd": 12000.0,
    })
    assert r_bad.status_code == 429

    r_ok = client.post("/api/v1/guard/blast-radius", json={
        "session_id": "sess-2",
        "call_count": 3,
        "blast_radius_usd": 150.0,
    })
    assert r_ok.status_code == 200


def test_pqc_threshold_seal():
    client.post("/api/v1/harden")
    r_bad = client.post("/api/v1/pqc/consensus-seal", json={
        "quorum_nodes": ["n1", "n2"],
        "kem_alg": "RSA-2048",
        "sig_alg": "ECDSA",
        "proposal_digest": "e" * 64,
    })
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/pqc/consensus-seal", json={
        "quorum_nodes": ["bft-n1", "bft-n2", "bft-n3", "bft-n4"],
        "kem_alg": "X25519_MLKEM768",
        "sig_alg": "ML-DSA-87",
        "proposal_digest": "e" * 64,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["quorum_size"] == 4
