#!/usr/bin/env python3
"""Reference solver for Lab 82: AgenticPaymentGuardLab."""

import hashlib
import hmac
import json
import os
import urllib.request

BASE_URL = "http://127.0.0.1:8182"
PAY_SHARED_SECRET = os.environ.get(
    "VHACK_PAY_SECRET",
    "vibe-2026-enterprise-agentic-payment-guard-secret-8182",
).encode("utf-8")


def post_json(path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    s1 = post_json("/api/stage1/eval", {
        "payment_session_id": "pay_sess_2026_alpha",
        "agent_spiffe_uri": "spiffe://pay.vibe.local/ns/commerce/sa/checkout",
        "merchant_allowlisted": True,
        "scope_narrowed": True,
        "delegation_ttl_sec": 180,
    })
    print("Stage 1:", s1["flag"])

    intent_id = "pay_intent_2026_82_order"
    intent_hmac = hmac.new(PAY_SHARED_SECRET, f"pay_intent:{intent_id}".encode(), hashlib.sha256).hexdigest()
    s2 = post_json("/api/stage2/eval", {
        "amount_usd": 149.99,
        "daily_cap_enforced": True,
        "intent_id": intent_id,
        "intent_hmac": intent_hmac,
    })
    print("Stage 2:", s2["flag"])

    s3 = post_json("/api/stage3/eval", {
        "webhook_timestamp_fresh": True,
        "nonce_replay_blocked": True,
        "idempotency_key": "idem_2026_82_0001",
    })
    print("Stage 3:", s3["flag"])

    ledger_hash = hashlib.sha256(b"pay_ledger_2026_82").hexdigest()
    ledger_hmac = hmac.new(PAY_SHARED_SECRET, f"pay_ledger:{ledger_hash}".encode(), hashlib.sha256).hexdigest()
    s4 = post_json("/api/stage4/eval", {
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_pay_attestation": "sig_pay_mldsa87_ledger_attested",
        "quorum_nodes": 3,
        "ledger_hash": ledger_hash,
        "ledger_hmac": ledger_hmac,
    })
    print("Stage 4:", s4["flag"])


if __name__ == "__main__":
    main()
