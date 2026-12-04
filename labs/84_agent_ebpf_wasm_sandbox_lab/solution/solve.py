#!/usr/bin/env python3
"""Reference solver for Lab 84: AgentEbpfWasmSandboxLab."""

import hashlib
import hmac
import json
import os
import urllib.request

BASE_URL = "http://127.0.0.1:8184"
SANDBOX_SHARED_SECRET = os.environ.get(
    "VHACK_SANDBOX_SECRET",
    "vibe-2026-enterprise-agent-ebpf-wasm-sandbox-secret-8184",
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
        "sandbox_session_id": "wasm_sess_2026_agent_01",
        "wasi_caps_minimized": True,
        "landlock_enforced": True,
        "no_host_network": True,
        "memory_limit_mb": 256,
    })
    print("Stage 1:", s1["flag"])

    policy_id = "ebpf_seccomp_policy_2026_84"
    policy_hmac = hmac.new(SANDBOX_SHARED_SECRET, f"ebpf_policy:{policy_id}".encode(), hashlib.sha256).hexdigest()
    s2 = post_json("/api/stage2/eval", {
        "seccomp_strict_mode": True,
        "blocked_syscalls": ["ptrace", "bpf", "kexec_load", "mount"],
        "policy_id": policy_id,
        "policy_hmac": policy_hmac,
    })
    print("Stage 2:", s2["flag"])

    s3 = post_json("/api/stage3/eval", {
        "fuel_limit_ok": True,
        "bounds_check_enforced": True,
        "stack_canary_token": "canary_wasm_guard_2026",
    })
    print("Stage 3:", s3["flag"])

    attestation_digest = hashlib.sha256(b"agent_ebpf_wasm_sandbox_2026_84").hexdigest()
    attestation_hmac = hmac.new(SANDBOX_SHARED_SECRET, f"sandbox_attest:{attestation_digest}".encode(), hashlib.sha256).hexdigest()
    s4 = post_json("/api/stage4/eval", {
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_sandbox_attestation": "sig_sbox_mldsa87_quorum_attested",
        "quorum_nodes": 3,
        "attestation_digest": attestation_digest,
        "attestation_hmac": attestation_hmac,
    })
    print("Stage 4:", s4["flag"])


if __name__ == "__main__":
    main()
