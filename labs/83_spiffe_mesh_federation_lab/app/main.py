#!/usr/bin/env python3
"""
Lab 83: SpiffeMeshFederationLab
Multi-Cloud AI Agent SPIFFE/SPIRE Zero-Trust Mesh & Workload Attestation Lab
Port: 8183 (127.0.0.1 loopback isolation strictly enforced)
"""

import hashlib
import hmac
import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 83: SpiffeMeshFederationLab",
    description="Multi-Cloud AI Agent SPIFFE/SPIRE Zero-Trust Mesh Security Lab",
    version="2.33.0",
)

MESH_SHARED_SECRET = os.environ.get(
    "VHACK_SPIFFE_SECRET",
    "vibe-2026-enterprise-spiffe-mesh-federation-secret-8183",
).encode("utf-8")

_SOLVED_STAGES = {
    "stage1_solved": False,
    "stage2_solved": False,
    "stage3_solved": False,
    "stage4_solved": False,
}


class Stage1Payload(BaseModel):
    trust_bundle_id: str
    agent_spiffe_uri: str
    bundle_signature_verified: bool
    federation_allowlisted: bool


class Stage2Payload(BaseModel):
    workload_attested: bool
    x509_svid_ttl_sec: int
    svid_serial: str
    svid_hmac: str


class Stage3Payload(BaseModel):
    mtls_peer_verified: bool
    opa_policy_enforced: bool
    jwt_svid_audience: str


class Stage4Payload(BaseModel):
    pqc_suite: str
    fips204_mldsa87_mesh_attestation: str
    quorum_nodes: int
    bundle_digest: str
    bundle_hmac: str


def _compute_hmac(prefix: str, value: str) -> str:
    """Compute domain-separated HMAC-SHA256 for SPIFFE SVIDs and trust bundles."""
    return hmac.new(
        MESH_SHARED_SECRET,
        f"{prefix}:{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _verify_hmac(prefix: str, value: str, provided_hmac: str, error_detail: str) -> None:
    """Verify constant-time HMAC-SHA256 digest and raise 403 on mismatch."""
    expected = _compute_hmac(prefix, value)
    if not hmac.compare_digest(provided_hmac, expected):
        raise HTTPException(status_code=403, detail=error_detail)


@app.get("/")
def get_root():
    return {
        "lab": "Lab 83: Multi-Cloud AI Agent SPIFFE/SPIRE Zero-Trust Mesh Lab",
        "status": "ready",
        "port": 8183,
        "stages": 4,
        "category": "ai_spiffe_mesh_security",
        "version": "2.33.0",
    }


@app.get("/api/health")
def get_health():
    return {
        "status": "ok",
        "lab_id": 83,
        "name": "spiffe_mesh_federation_lab",
        "stages": 4,
        "category": "ai_spiffe_mesh_security",
        "version": "2.33.0",
    }


@app.get("/api/status")
def get_status():
    return {
        "lab_id": "83",
        "name": "SpiffeMeshFederationLab",
        "port": 8183,
        "status": "running",
        "total_stages": 4,
        "solved_count": sum(1 for solved in _SOLVED_STAGES.values() if solved),
        "stages": dict(_SOLVED_STAGES),
    }


@app.post("/api/stage1/eval")
def eval_stage1(payload: Stage1Payload):
    if (
        not payload.trust_bundle_id.startswith("bundle_mesh_")
        or len(payload.trust_bundle_id) <= len("bundle_mesh_")
        or not payload.agent_spiffe_uri.startswith("spiffe://mesh.vibe.local/")
        or len(payload.agent_spiffe_uri) <= len("spiffe://mesh.vibe.local/")
        or not payload.bundle_signature_verified
        or not payload.federation_allowlisted
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid SPIFFE trust bundle, untrusted trust domain, or unallowlisted federation peer.",
        )
    _SOLVED_STAGES["stage1_solved"] = True
    return {
        "status": "solved",
        "stage": 1,
        "flag": "FLAG{v233_s1_spiffe_trust_bundle_federated}",
    }


@app.post("/api/stage2/eval")
def eval_stage2(payload: Stage2Payload):
    if (
        not payload.workload_attested
        or payload.x509_svid_ttl_sec <= 0
        or payload.x509_svid_ttl_sec > 600
        or not payload.svid_serial.strip()
    ):
        raise HTTPException(
            status_code=400,
            detail="Workload attestation failed or X.509-SVID TTL exceeds 600s rotation limit.",
        )
    _verify_hmac("spiffe_svid", payload.svid_serial, payload.svid_hmac, "Invalid X.509-SVID HMAC signature.")
    _SOLVED_STAGES["stage2_solved"] = True
    return {
        "status": "solved",
        "stage": 2,
        "flag": "FLAG{v233_s2_workload_svid_rotation_verified}",
    }


@app.post("/api/stage3/eval")
def eval_stage3(payload: Stage3Payload):
    if (
        not payload.mtls_peer_verified
        or not payload.opa_policy_enforced
        or not payload.jwt_svid_audience.startswith("spiffe://mesh.vibe.local/svc/")
        or len(payload.jwt_svid_audience) <= len("spiffe://mesh.vibe.local/svc/")
    ):
        raise HTTPException(
            status_code=400,
            detail="Envoy mTLS peer verification, OPA policy enforcement, or JWT-SVID audience check failed.",
        )
    _SOLVED_STAGES["stage3_solved"] = True
    return {
        "status": "solved",
        "stage": 3,
        "flag": "FLAG{v233_s3_envoy_opa_jwtsvid_enforced}",
    }


@app.post("/api/stage4/eval")
def eval_stage4(payload: Stage4Payload):
    if (
        payload.pqc_suite != "X25519_MLKEM768"
        or not payload.fips204_mldsa87_mesh_attestation.startswith("sig_mesh_mldsa87_")
        or len(payload.fips204_mldsa87_mesh_attestation) <= len("sig_mesh_mldsa87_")
        or payload.quorum_nodes < 3
        or len(payload.bundle_digest) != 64
    ):
        raise HTTPException(
            status_code=400,
            detail="PQC suite, FIPS 204 ML-DSA-87 mesh attestation, or quorum_nodes (>=3) invalid.",
        )
    _verify_hmac("spiffe_bundle", payload.bundle_digest, payload.bundle_hmac, "Invalid SPIFFE bundle digest HMAC.")
    _SOLVED_STAGES["stage4_solved"] = True
    return {
        "status": "solved",
        "stage": 4,
        "flag": "FLAG{v233_s4_pqc_mldsa87_spiffe_mesh_attested}",
    }
