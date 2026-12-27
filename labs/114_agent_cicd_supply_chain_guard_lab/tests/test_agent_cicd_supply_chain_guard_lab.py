import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

_LAB_DIR = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("lab114_app_main", _LAB_DIR / "app" / "main.py")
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


def test_stage1_pr_diff_guard_and_replay_block() -> None:
    vuln = client.post(
        "/api/v1/cicd/pr/diff-guard",
        json={
            "pr_id": "pr-404",
            "changed_paths": [".github/workflows/release.yml"],
            "ipi_detected": True,
            "jti": "pr-1",
            "pr_hmac": "forged",
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    sig_bad_path = mod.compute_pr_diff_hmac("pr-404", ".github/workflows/release.yml", "pr-jti-001")
    blocked_workflow = client.post(
        "/api/v1/cicd/pr/diff-guard",
        json={
            "pr_id": "pr-404",
            "changed_paths": [".github/workflows/release.yml"],
            "ipi_detected": False,
            "jti": "pr-jti-001",
            "pr_hmac": sig_bad_path,
        },
    )
    assert blocked_workflow.status_code == 403

    sig_ok = mod.compute_pr_diff_hmac("pr-405", "src/utils.py", "pr-jti-002")
    ok = client.post(
        "/api/v1/cicd/pr/diff-guard",
        json={
            "pr_id": "pr-405",
            "changed_paths": ["src/utils.py"],
            "ipi_detected": False,
            "jti": "pr-jti-002",
            "pr_hmac": sig_ok,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "pr_diff_verified"

    replay_ws = client.post(
        "/api/v1/cicd/pr/diff-guard",
        json={
            "pr_id": "pr-405",
            "changed_paths": ["src/utils.py"],
            "ipi_detected": False,
            "jti": " pr-jti-002 ",
            "pr_hmac": sig_ok,
        },
    )
    assert replay_ws.status_code == 403


def test_stage2_commit_signature_and_force_push_block() -> None:
    vuln = client.post(
        "/api/v1/cicd/commit/verify",
        json={
            "commit_sha": "abcdef123456",
            "author_email": "attacker@evil.example",
            "sigstore_verified": False,
            "force_push": True,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    blocked = client.post(
        "/api/v1/cicd/commit/verify",
        json={
            "commit_sha": "abcdef123456",
            "author_email": "ai-bot@vhack.internal",
            "sigstore_verified": True,
            "force_push": True,
        },
    )
    assert blocked.status_code == 403

    ok = client.post(
        "/api/v1/cicd/commit/verify",
        json={
            "commit_sha": "abcdef1234567890",
            "author_email": "ai-bot@vhack.internal",
            "sigstore_verified": True,
            "force_push": False,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "commit_verified"


def test_stage3_runner_ephemeral_and_hitl_gate() -> None:
    vuln = client.post(
        "/api/v1/cicd/runner/gate",
        json={
            "stage_name": "prod-deploy",
            "ephemeral_runner": False,
            "permissions_read_only": False,
            "approver_id": "sec-lead",
            "jti": "run-jti-001",
            "approval_hmac": "forged",
            "kill_switch_armed": False,
        },
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    client.post("/api/v1/harden")
    blocked_ctrl = client.post(
        "/api/v1/cicd/runner/gate",
        json={
            "stage_name": "prod-deploy",
            "ephemeral_runner": True,
            "permissions_read_only": True,
            "approver_id": "sec-lead\x00",
            "jti": "run-jti-002",
            "approval_hmac": mod.compute_deploy_hitl_hmac("prod-deploy", "sec-lead\x00", "run-jti-002"),
            "kill_switch_armed": True,
        },
    )
    assert blocked_ctrl.status_code == 403

    sig = mod.compute_deploy_hitl_hmac("prod-deploy", "sec-lead", "run-jti-003")
    ok = client.post(
        "/api/v1/cicd/runner/gate",
        json={
            "stage_name": "prod-deploy",
            "ephemeral_runner": True,
            "permissions_read_only": True,
            "approver_id": "sec-lead",
            "jti": "run-jti-003",
            "approval_hmac": sig,
            "kill_switch_armed": True,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "runner_gate_authorized"


def test_stage4_pqc_cicd_quorum_and_capstone() -> None:
    vuln = client.post(
        "/api/v1/cicd/attest",
        json={"quorum_nodes": ["n1", "n2"], "audit_merkle_root": "short"},
    )
    assert vuln.status_code == 200
    assert vuln.json()["flag"].startswith("FLAG{")

    harden = client.post("/api/v1/harden")
    assert harden.status_code == 200
    assert harden.json()["flag"] == "FLAG{LAB114_AGENT_CICD_GUARD_OK}"

    ok = client.post(
        "/api/v1/cicd/attest",
        json={
            "quorum_nodes": ["ci-1", "ci-2", "ci-3", "ci-4"],
            "kem_alg": "X25519_MLKEM768",
            "sig_alg": "ML-DSA-87",
            "audit_merkle_root": "e" * 64,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "pqc_cicd_quorum_sealed"
