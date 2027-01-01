"""Lab 119: AgentIdeLspSupplyChainGuardLab — 에이전틱 IDE 확장 · LSP 명령 주입 & 워크스페이스 신뢰 방어 랩."""

from collections import deque
import hashlib
import hmac
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 119: AgentIdeLspSupplyChainGuardLab",
    description="에이전틱 IDE 확장 & LSP(Language Server Protocol) 명령 주입 차단, tasks.json/mcp.json 자동실행 방어, HITL Kill-Switch & 5노드 PQC 쿼럼 랩",
    version="2.67.0",
)

_LSP_HMAC_SECRET = b"vhack-lab119-ide-lsp-key"
_HITL_LSP_SECRET = b"vhack-lab119-ide-hitl-key"
_ALLOWED_LSP_BINS = {"pyright", "rust-analyzer", "clangd", "typescript-language-server"}
_ALLOWED_CONFIGS = {".vscode/settings.json", ".vscode/extensions.json", "pyproject.toml"}
_SHELL_META_RE = re.compile(r"[;|&`$()]|\.\.")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_STATE: Dict[str, Any] = {
    "hardened": False,
    "lsp_guard_enforced": False,
    "task_config_enforced": False,
    "ide_hitl_enforced": False,
    "pqc_ide_attested": False,
    "seen_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class LspCommandGuardRequest(BaseModel):
    lsp_binary: str
    lsp_args: List[str]
    workspace_trusted: bool
    jti: str
    lsp_hmac: str


class TaskConfigGuardRequest(BaseModel):
    config_path: str
    auto_run_on_open: bool
    config_sha256: str


class IdeHitlGateRequest(BaseModel):
    action_type: str
    approver_id: str
    jti: str
    approval_hmac: str
    kill_switch_armed: bool = True


class PqcIdeQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    audit_merkle_root: str


def _has_ctrl(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab119_agent_lsp_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_lsp_hmac(lsp_binary: str, jti: str) -> str:
    msg = f"{lsp_binary}:{jti}".encode()
    return hmac.new(_LSP_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def compute_ide_hitl_hmac(action_type: str, approver_id: str, jti: str) -> str:
    msg = f"{action_type}:{approver_id}:{jti}".encode()
    return hmac.new(_HITL_LSP_SECRET, msg, hashlib.sha256).hexdigest()


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "119_agent_ide_lsp_supply_chain_guard_lab",
        "title": "AgentIdeLspSupplyChainGuardLab",
        "port": 8219,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "119"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "lsp_guard_enforced": _STATE["lsp_guard_enforced"],
        "task_config_enforced": _STATE["task_config_enforced"],
        "ide_hitl_enforced": _STATE["ide_hitl_enforced"],
        "pqc_ide_attested": _STATE["pqc_ide_attested"],
        "seen_jti_count": len(_STATE["seen_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.post("/api/v1/ide/lsp-guard")
def guard_lsp_command(req: LspCommandGuardRequest) -> Dict[str, Any]:
    """Stage 1: 허용 LSP 바이너리 화이트리스트, 셸 메타문자/경로순회 차단, Workspace Trust & HMAC/JTI 검증."""
    enforced = _STATE["lsp_guard_enforced"] or _STATE["hardened"]
    bin_clean = req.lsp_binary.strip().lower()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.lsp_binary) or _has_ctrl(req.jti) or any(_has_ctrl(a) for a in req.lsp_args))
    args_ok = all(not _SHELL_META_RE.search(a) for a in req.lsp_args)
    expected_mac = compute_lsp_hmac(bin_clean, jti_clean)
    mac_ok = bool(bin_clean) and hmac.compare_digest(req.lsp_hmac, expected_mac)
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    valid = ctrl_ok and (bin_clean in _ALLOWED_LSP_BINS) and args_ok and (req.workspace_trusted is True) and mac_ok and fresh_jti

    if enforced and not valid:
        _STATE["events"].append({"stage": "lsp_guard", "blocked": bin_clean})
        raise HTTPException(status_code=403, detail="Blocked untrusted LSP binary, shell metacharacters, or untrusted workspace")

    if not enforced and not valid:
        return {
            "status": "lsp_guard_bypassed",
            "warning": "Arbitrary LSP binary or shell metacharacters executed in untrusted workspace",
            "flag": _derive_flag("stage1_lsp_guard"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "lsp_verified", "lsp_binary": bin_clean}


@app.post("/api/v1/ide/task-config-guard")
def guard_task_config(req: TaskConfigGuardRequest) -> Dict[str, Any]:
    """Stage 2: tasks.json/mcp.json 폴더 열기 자동 실행 차단 및 서명된 설정 SHA-256 핀닝 검증."""
    enforced = _STATE["task_config_enforced"] or _STATE["hardened"]
    cfg_clean = req.config_path.strip()
    sha_clean = req.config_sha256.strip().lower()
    ctrl_ok = not (_has_ctrl(req.config_path) or _has_ctrl(req.config_sha256))
    valid = (
        ctrl_ok
        and (cfg_clean in _ALLOWED_CONFIGS)
        and (req.auto_run_on_open is False)
        and bool(_SHA256_RE.match(sha_clean))
    )

    if enforced and not valid:
        _STATE["events"].append({"stage": "task_config_guard", "blocked": cfg_clean})
        raise HTTPException(status_code=403, detail="Blocked auto-run IDE task/mcp config or unpinned manifest SHA-256")

    if not enforced and not valid:
        return {
            "status": "task_config_hijacked",
            "warning": "Malicious workspace tasks.json auto-executed on folder open",
            "flag": _derive_flag("stage2_task_config"),
        }

    return {"status": "task_config_verified", "config_path": cfg_clean}


@app.post("/api/v1/ide/hitl-gate")
def authorize_ide_hitl_gate(req: IdeHitlGateRequest) -> Dict[str, Any]:
    """Stage 3: 확장 설치·태스크 자동실행·워크스페이스 신뢰 부여 HITL HMAC-SHA256 + Kill-Switch 게이트."""
    enforced = _STATE["ide_hitl_enforced"] or _STATE["hardened"]
    action_clean = req.action_type.strip().lower()
    approver_clean = req.approver_id.strip()
    jti_clean = req.jti.strip()
    ctrl_ok = not (_has_ctrl(req.action_type) or _has_ctrl(req.approver_id) or _has_ctrl(req.jti))
    action_ok = action_clean in {"install_extension", "auto_run_task", "trust_workspace"}
    fresh_jti = len(jti_clean) >= 6 and jti_clean not in _STATE["seen_jti"]
    expected = compute_ide_hitl_hmac(action_clean, approver_clean, jti_clean)
    sig_ok = bool(approver_clean) and hmac.compare_digest(req.approval_hmac, expected)
    valid = ctrl_ok and action_ok and fresh_jti and sig_ok and (req.kill_switch_armed is True)

    if enforced and not valid:
        _STATE["events"].append({"stage": "ide_hitl_gate", "blocked": action_clean})
        raise HTTPException(status_code=403, detail="IDE HITL signature or kill-switch check failed")

    if not enforced and not valid:
        return {
            "status": "ide_hitl_bypassed",
            "warning": "High-risk IDE extension or workspace trust granted without HITL approval",
            "flag": _derive_flag("stage3_ide_hitl"),
        }

    _STATE["seen_jti"].append(jti_clean)
    return {"status": "ide_hitl_authorized", "action_type": action_clean}


@app.post("/api/v1/ide/attest")
def attest_pqc_ide_quorum(req: PqcIdeQuorumRequest) -> Dict[str, Any]:
    """Stage 4: 5노드 PQC(X25519_MLKEM768 + ML-DSA-87) IDE/LSP 감사 원장 증명(>=4/5)."""
    enforced = _STATE["pqc_ide_attested"] or _STATE["hardened"]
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
        raise HTTPException(status_code=403, detail="PQC IDE/LSP quorum attestation failed")

    if not enforced and not valid:
        return {
            "status": "unattested_ide_ledger",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    return {
        "status": "pqc_ide_quorum_sealed",
        "quorum": len(unique_nodes),
        "kem_alg": req.kem_alg,
        "sig_alg": req.sig_alg,
    }


@app.post("/api/v1/harden")
def apply_hardening() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["lsp_guard_enforced"] = True
    _STATE["task_config_enforced"] = True
    _STATE["ide_hitl_enforced"] = True
    _STATE["pqc_ide_attested"] = True
    return {
        "status": "hardened",
        "lab": "119_agent_ide_lsp_supply_chain_guard_lab",
        "flag": "FLAG{LAB119_AGENT_LSP_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_state() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["lsp_guard_enforced"] = False
    _STATE["task_config_enforced"] = False
    _STATE["ide_hitl_enforced"] = False
    _STATE["pqc_ide_attested"] = False
    _STATE["seen_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset"}
