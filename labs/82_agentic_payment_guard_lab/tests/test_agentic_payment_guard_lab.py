import hashlib
import hmac
import importlib.util
import os
import sys
from fastapi.testclient import TestClient

_app_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))
_spec = importlib.util.spec_from_file_location("lab_82_main", _app_path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["lab_82_main"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app
PAY_SHARED_SECRET = _mod.PAY_SHARED_SECRET
client = TestClient(app)


def test_health_status_and_root():
    r1 = client.get("/")
    assert r1.status_code == 200
    assert r1.json()["status"] == "ready"
    assert r1.json()["port"] == 8182

    r2 = client.get("/api/health")
    assert r2.status_code == 200
    assert r2.json()["status"] == "ok"
    assert r2.json()["lab_id"] == 82
    assert r2.json()["stages"] == 4

    r3 = client.get("/api/status")
    assert r3.status_code == 200
    assert r3.json()["lab_id"] == "82"
    assert r3.json()["total_stages"] == 4


def test_stage1_success_and_failure():
    ok = client.post("/api/stage1/eval", json={
        "payment_session_id": "pay_sess_2026_alpha",
        "agent_spiffe_uri": "spiffe://pay.vibe.local/ns/commerce/sa/checkout",
        "merchant_allowlisted": True,
        "scope_narrowed": True,
        "delegation_ttl_sec": 180,
    })
    assert ok.status_code == 200
    assert "FLAG{v232_s1_agent_pay_scope_spiffe_locked}" in ok.json()["flag"]

    bad = client.post("/api/stage1/eval", json={
        "payment_session_id": "rogue_pay",
        "agent_spiffe_uri": "spiffe://evil.local/sa/x",
        "merchant_allowlisted": False,
        "scope_narrowed": False,
        "delegation_ttl_sec": 3600,
    })
    assert bad.status_code == 400


def test_stage2_success_and_invalid_hmac():
    iid = "pay_intent_2026_82_order"
    mac = hmac.new(PAY_SHARED_SECRET, f"pay_intent:{iid}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage2/eval", json={
        "amount_usd": 149.99,
        "daily_cap_enforced": True,
        "intent_id": iid,
        "intent_hmac": mac,
    })
    assert ok.status_code == 200
    assert "FLAG{v232_s2_agent_pay_cap_hmac_verified}" in ok.json()["flag"]

    bad = client.post("/api/stage2/eval", json={
        "amount_usd": 149.99,
        "daily_cap_enforced": True,
        "intent_id": iid,
        "intent_hmac": "deadbeef",
    })
    assert bad.status_code == 403

    over_cap = client.post("/api/stage2/eval", json={
        "amount_usd": 750.0,
        "daily_cap_enforced": True,
        "intent_id": iid,
        "intent_hmac": mac,
    })
    assert over_cap.status_code == 400


def test_stage3_success_and_failure():
    ok = client.post("/api/stage3/eval", json={
        "webhook_timestamp_fresh": True,
        "nonce_replay_blocked": True,
        "idempotency_key": "idem_2026_82_0001",
    })
    assert ok.status_code == 200
    assert "FLAG{v232_s3_webhook_antireplay_idempotent}" in ok.json()["flag"]

    bad = client.post("/api/stage3/eval", json={
        "webhook_timestamp_fresh": False,
        "nonce_replay_blocked": False,
        "idempotency_key": "bad_key",
    })
    assert bad.status_code == 400


def test_stage4_success_and_invalid_attestation():
    ledger_hash = hashlib.sha256(b"pay_ledger_2026_82").hexdigest()
    ledger_hmac = hmac.new(PAY_SHARED_SECRET, f"pay_ledger:{ledger_hash}".encode(), hashlib.sha256).hexdigest()
    ok = client.post("/api/stage4/eval", json={
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_pay_attestation": "sig_pay_mldsa87_ledger_attested",
        "quorum_nodes": 3,
        "ledger_hash": ledger_hash,
        "ledger_hmac": ledger_hmac,
    })
    assert ok.status_code == 200
    assert "FLAG{v232_s4_pqc_mldsa87_payment_ledger_attested}" in ok.json()["flag"]

    bad = client.post("/api/stage4/eval", json={
        "pqc_suite": "RSA_2048",
        "fips204_mldsa87_pay_attestation": "invalid",
        "quorum_nodes": 1,
        "ledger_hash": ledger_hash,
        "ledger_hmac": ledger_hmac,
    })
    assert bad.status_code == 400

    status = client.get("/api/status").json()
    assert status["solved_count"] == 4
    assert all(status["stages"].values())
