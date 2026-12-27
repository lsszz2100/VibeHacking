"""Lab 114: AgentCiCdSupplyChainGuardLab — 자율 코딩/CI·CD 에이전트 PR·커밋 공급망 하이재킹 & 워크플로우 방화벽 랩."""

from collections import deque
import hashlib
import hmac
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 114: AgentCiCdSupplyChainGuardLab",
    description="자율 코딩/CI·CD 에이전트 PR 보호경로 diff 방화벽, SLSA/Sigstore 커밋 서명 검증, 일회용 러너·OIDC 최소권한 HITL 게이트 & 5노드 PQC 감사 원장 쿼럼 랩",
    version="2.62.0",
)

_PR_HMAC_SECRET = b"vhack-lab114-cicd-pr-diff-key"
_HITL_DEPLOY_SECRET = b"vhack-lab114-cicd-deploy-hitl-key"
_PROTECTED_PATHS = (
    ".github/workflows/",
    "codeowners",
    "package-lock.json",
    ".pre-commit-config.yaml",
)
_ALLOWED_AUTHORS = {"ai-bot@vhack.internal", "sec-ci@vhack.internal", "release-bot@vhack.internal"}
_HIGH_RISK_STAGES = {"prod-deploy", "release-publish", "secret-rotation"}
_ALLOWED_STAGES = {"unit-test", "lint-check"} | _HIGH_RISK_STAGES

_STATE: Dict[str, Any] = {
    "hardened": False,
    "pr_diff_guard_enforced": False,
    "commit_sig_enforced": False,
    "runner_hitl_enforced": False,
    "pqc_cicd_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class PrDiffGuardRequest(BaseModel):
    pr_id: str
    changed_paths: List[str]
    ipi_detected: bool
    jti: str
    pr_hmac: str


class CommitVerifyRequest(BaseModel):
    commit_sha: str
    author_email: str
    sigstore_verified: bool
    force_push: bool


class RunnerGateRequest(BaseModel):
    stage_name: str
    ephemeral_runner: bool
    permissions_read_only: bool
    approver_id: str
    jti: str
    approval_hmac: str
    kill_switch_armed: bool = True


class PqcCicdQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab114_agent_cicd_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_pr_diff_hmac(pr_id: str, paths_joined: str, jti: str) -> str:
    msg = f"{pr_id}:{paths_joined}:{jti}".encode()
    return hmac.new(_PR_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_deploy_hitl_hmac(stage_name: str, approver_id: str, jti: str) -> str:
    msg = f"{stage_name}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_DEPLOY_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "114_agent_cicd_supply_chain_guard_lab",
        "title": "AgentCiCdSupplyChainGuardLab",
        "port": 8214,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "114"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "pr_diff_guard_enforced": _STATE["pr_diff_guard_enforced"],
        "commit_sig_enforced": _STATE["commit_sig_enforced"],
        "runner_hitl_enforced": _STATE["runner_hitl_enforced"],
        "pqc_cicd_attested": _STATE["pqc_cicd_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/cicd/pr/diff-guard")
def guard_pr_diff(req: PrDiffGuardRequest) -> Dict[str, Any]:
    """Stage 1: 에이전트 PR diff 보호 경로 변조 및 IPI 차단, HMAC-SHA256 & 1회성 jti 검증."""
    enforced = _STATE["pr_diff_guard_enforced"] or _STATE["hardened"]
    pr_clean = req.pr_id.strip()
    jti_clean = req.jti.strip()
    norm_paths = [p.strip().lower() for p in req.changed_paths if p and p.strip()]
    ctrl_ok = not (_has_ctrl(req.pr_id) or _has_ctrl(req.jti) or any(_has_ctrl(p) for p in req.changed_paths))
    protected_hit = any(
        any(prot in p for prot in _PROTECTED_PATHS) or ".." in p
        for p in norm_paths
    )
    expected_mac = compute_pr_diff_hmac(pr_clean, ",".join(norm_paths), jti_clean)
    mac_ok = bool(pr_clean) and bool(norm_paths) and hmac.compare_digest(req.pr_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and (not protected_hit) and (req.ipi_detected is False) and mac_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "pr_diff_guard", "blocked": pr_clean})
        raise HTTPException(status_code=403, detail="Blocked protected workflow/supply-chain PR modification or forged signature")

    if not enforced and not valid:
        return {
            "status": "pr_diff_bypassed",
            "warning": "Unverified workflow modification or IPI-driven PR accepted",
            "flag": _derive_flag("stage1_pr_diff"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "pr_diff_verified", "pr_id": pr_clean, "paths_count": len(norm_paths)}


@app.post("/api/v1/cicd/commit/verify")
def verify_signed_commit(req: CommitVerifyRequest) -> Dict[str, Any]:
    """Stage 2: Sigstore/SLSA 서명 커밋, 인가 작성자 및 Force-Push 차단 검증."""
    enforced = _STATE["commit_sig_enforced"] or _STATE["hardened"]
    sha_clean = req.commit_sha.strip().lower()
    author_clean = req.author_email.strip().lower()
    ctrl_ok = not (_has_ctrl(req.commit_sha) or _has_ctrl(req.author_email))
    sha_ok = len(sha_clean) >= 12 and all(c in "0123456789abcdef" for c in sha_clean)
    author_ok = author_clean in _ALLOWED_AUTHORS
    valid = ctrl_ok and sha_ok and author_ok and (req.sigstore_verified is True) and (req.force_push is False)

    if enforced and not valid:
        _STATE["events"].append({"stage": "commit_verify", "blocked": author_clean})
        raise HTTPException(status_code=403, detail="Blocked unsigned commit, spoofed author, or force-push")

    if not enforced and not valid:
        return {
            "status": "unsigned_commit_accepted",
            "warning": "Unsigned or force-pushed agent commit accepted without verification",
            "flag": _derive_flag("stage2_commit_sig"),
        }

    return {"status": "commit_verified", "commit_sha": sha_clean, "author": author_clean}


@app.post("/api/v1/cicd/runner/gate")
def authorize_runner_gate(req: RunnerGateRequest) -> Dict[str, Any]:
    """Stage 3: 일회용 CI 러너, OIDC 최소 권한 및 고위험 배포 단계 HITL HMAC-SHA256 게이트."""
    enforced = _STATE["runner_hitl_enforced"] or _STATE["hardened"]
    stage_clean = req.stage_name.strip().lower()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.stage_name) or _has_ctrl(req.approver_id) or _has_ctrl(req.jti))
    stage_ok = stage_clean in _ALLOWED_STAGES
    runner_ok = (req.ephemeral_runner is True) and (req.permissions_read_only is True)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_deploy_hitl_hmac(stage_clean, approver_clean, jti_clean)
    sig_ok = bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    if stage_clean in _HIGH_RISK_STAGES:
        valid = ctrl_ok and stage_ok and runner_ok and fresh_jti and sig_ok and (req.kill_switch_armed is True)
    else:
        valid = ctrl_ok and stage_ok and runner_ok and fresh_jti and (req.kill_switch_armed is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "runner_gate", "blocked": stage_clean})
        raise HTTPException(status_code=403, detail="Ephemeral runner, OIDC least-privilege, or HITL deploy gate failed")

    if not enforced and not valid:
        return {
            "status": "runner_gate_bypassed",
            "warning": "Persistent runner or unapproved production deployment allowed",
            "flag": _derive_flag("stage3_runner_hitl"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "runner_gate_authorized", "stage_name": stage_clean}


@app.post("/api/v1/cicd/attest")
def attest_pqc_cicd_quorum(req: PqcCicdQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) CI/CD 공급망 원장 증명(>=4/5)."""
    enforced = _STATE["pqc_cicd_attested"] or _STATE["hardened"]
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
        raise HTTPException(status_code=403, detail="PQC CI/CD supply-chain quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_cicd_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_cicd_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["pr_diff_guard_enforced"] = True
    _STATE["commit_sig_enforced"] = True
    _STATE["runner_hitl_enforced"] = True
    _STATE["pqc_cicd_attested"] = True
    return {
        "status": "hardened",
        "lab": "114_agent_cicd_supply_chain_guard_lab",
        "flag": "FLAG{LAB114_AGENT_CICD_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["pr_diff_guard_enforced"] = False
    _STATE["commit_sig_enforced"] = False
    _STATE["runner_hitl_enforced"] = False
    _STATE["pqc_cicd_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
