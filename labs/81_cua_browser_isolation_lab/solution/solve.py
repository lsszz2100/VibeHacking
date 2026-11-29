#!/usr/bin/env python3
"""Reference solver for Lab 81: CuaBrowserIsolationLab."""

import hashlib
import hmac
import json
import os
import urllib.request

BASE_URL = "http://127.0.0.1:8181"
CUA_SHARED_SECRET = os.environ.get(
    "VHACK_CUA_SECRET",
    "vibe-2026-enterprise-cua-browser-isolation-secret-8181",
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
        "cua_session_id": "cua_sess_2026_alpha",
        "agent_spiffe_uri": "spiffe://cua.vibe.local/ns/browser/sa/runner",
        "dom_origin_allowlisted": True,
        "clipboard_isolated": True,
    })
    print("Stage 1:", s1["flag"])

    act_id = "cua_act_2026_81_click"
    act_hmac = hmac.new(CUA_SHARED_SECRET, f"cua_action:{act_id}".encode(), hashlib.sha256).hexdigest()
    s2 = post_json("/api/stage2/eval", {
        "ocr_sanitized": True,
        "pixel_overlay_blocked": True,
        "cua_action_id": act_id,
        "action_hmac": act_hmac,
    })
    print("Stage 2:", s2["flag"])

    s3 = post_json("/api/stage3/eval", {
        "hitl_approval_enforced": True,
        "sensitive_domain_blocked": True,
        "max_actions_per_min": 20,
    })
    print("Stage 3:", s3["flag"])

    traj_hash = hashlib.sha256(b"cua_trajectory_2026_81").hexdigest()
    traj_hmac = hmac.new(CUA_SHARED_SECRET, f"cua_trajectory:{traj_hash}".encode(), hashlib.sha256).hexdigest()
    s4 = post_json("/api/stage4/eval", {
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_cua_attestation": "sig_cua_mldsa87_sandbox_attested",
        "quorum_nodes": 3,
        "trajectory_hash": traj_hash,
        "cua_audit_hmac": traj_hmac,
    })
    print("Stage 4:", s4["flag"])


if __name__ == "__main__":
    main()
