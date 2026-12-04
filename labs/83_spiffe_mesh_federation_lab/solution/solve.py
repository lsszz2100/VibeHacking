#!/usr/bin/env python3
"""Reference solver for Lab 83: SpiffeMeshFederationLab."""

import hashlib
import hmac
import json
import os
import urllib.request

BASE_URL = "http://127.0.0.1:8183"
MESH_SHARED_SECRET = os.environ.get(
    "VHACK_SPIFFE_SECRET",
    "vibe-2026-enterprise-spiffe-mesh-federation-secret-8183",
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
        "trust_bundle_id": "bundle_mesh_2026_prod",
        "agent_spiffe_uri": "spiffe://mesh.vibe.local/ns/agents/sa/orchestrator",
        "bundle_signature_verified": True,
        "federation_allowlisted": True,
    })
    print("Stage 1:", s1["flag"])

    svid_serial = "svid_2026_83_x509_001"
    svid_hmac = hmac.new(MESH_SHARED_SECRET, f"spiffe_svid:{svid_serial}".encode(), hashlib.sha256).hexdigest()
    s2 = post_json("/api/stage2/eval", {
        "workload_attested": True,
        "x509_svid_ttl_sec": 300,
        "svid_serial": svid_serial,
        "svid_hmac": svid_hmac,
    })
    print("Stage 2:", s2["flag"])

    s3 = post_json("/api/stage3/eval", {
        "mtls_peer_verified": True,
        "opa_policy_enforced": True,
        "jwt_svid_audience": "spiffe://mesh.vibe.local/svc/payment-broker",
    })
    print("Stage 3:", s3["flag"])

    bundle_digest = hashlib.sha256(b"spiffe_mesh_bundle_2026_83").hexdigest()
    bundle_hmac = hmac.new(MESH_SHARED_SECRET, f"spiffe_bundle:{bundle_digest}".encode(), hashlib.sha256).hexdigest()
    s4 = post_json("/api/stage4/eval", {
        "pqc_suite": "X25519_MLKEM768",
        "fips204_mldsa87_mesh_attestation": "sig_mesh_mldsa87_quorum_attested",
        "quorum_nodes": 3,
        "bundle_digest": bundle_digest,
        "bundle_hmac": bundle_hmac,
    })
    print("Stage 4:", s4["flag"])


if __name__ == "__main__":
    main()
