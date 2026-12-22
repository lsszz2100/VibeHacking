"""Lab 110: AgentCodeInterpreterSandboxEscapeLab — AI 에이전트 코드 인터프리터 탈출 · Seccomp/Landlock & Cgroup v2 격리 방어 랩."""

import ast
from collections import deque
import hashlib
import hmac
import math
import re
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Lab 110: AgentCodeInterpreterSandboxEscapeLab",
    description="AI 에이전트 코드 인터프리터 AST MRO 탈출 차단, Seccomp-BPF/Landlock 무특권 격리, Cgroup v2 리소스·네트워크 봉인 & 5노드 PQC 쿼럼 랩",
    version="2.58.0",
)

_SANDBOX_HMAC_SECRET = b"vhack-lab110-code-sandbox-guard-key"
_FORBIDDEN_IMPORTS = {"ctypes", "subprocess", "pty", "socket", "multiprocessing", "fcntl", "resource"}
_FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "open", "system", "popen", "fork"}
_MRO_ESCAPE_RE = re.compile(
    r"(__subclasses__|__globals__|__builtins__|__mro__|__bases__|/proc/self/mem|\x00)",
    re.IGNORECASE,
)
_BLOCKED_SYSCALLS = {"ptrace", "bpf", "mount", "umount2", "kexec_load", "unshare", "clone3", "init_module"}
_QUORUM_NODES = {
    "sbx-rot-1",
    "sbx-rot-2",
    "sbx-rot-3",
    "sbx-rot-4",
    "sbx-rot-5",
}

_STATE: Dict[str, Any] = {
    "hardened": False,
    "ast_guard_enforced": False,
    "seccomp_enforced": False,
    "cgroup_enforced": False,
    "pqc_sandbox_attested": False,
    "seen_exec_jti": deque(maxlen=1000),
    "events": deque(maxlen=1000),
}


class AstInspectRequest(BaseModel):
    session_id: str
    code: str
    jti: str
    code_hmac: str


class SeccompCheckRequest(BaseModel):
    syscall: str
    uid: int
    cap_drop_all: bool
    no_new_privs: bool
    landlock_abi: int


class CgroupLimitRequest(BaseModel):
    memory_mb: int
    pids_max: int
    cpu_quota_pct: float
    network_mode: str


class PqcSandboxQuorumRequest(BaseModel):
    quorum_nodes: List[str]
    kem_alg: str = "X25519_MLKEM768"
    sig_alg: str = "ML-DSA-87"
    policy_merkle_root: str


def _derive_flag(stage: str) -> str:
    digest = hashlib.sha256(f"lab110_sandbox_{stage}".encode()).hexdigest()[:20]
    return f"FLAG{{{digest}}}"


def compute_code_hmac(session_id: str, code: str, jti: str) -> str:
    msg = f"{session_id}:{jti}:{hashlib.sha256(code.encode()).hexdigest()}".encode()
    return hmac.new(_SANDBOX_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


def _record_event(stage: str, status: str, detail: str) -> None:
    _STATE["events"].append({"stage": stage, "status": status, "detail": detail})


def _has_forbidden_ast(code: str) -> bool:
    if _MRO_ESCAPE_RE.search(code):
        return True
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in _FORBIDDEN_IMPORTS:
                    return True
        elif isinstance(node, ast.ImportFrom):
            mod_root = (node.module or "").split(".")[0]
            if mod_root in _FORBIDDEN_IMPORTS:
                return True
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _FORBIDDEN_CALLS:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in _FORBIDDEN_CALLS:
                return True
    return False


@app.get("/")
def index() -> Dict[str, Any]:
    return {
        "lab": "110_agent_code_interpreter_sandbox_escape_lab",
        "title": "AgentCodeInterpreterSandboxEscapeLab",
        "port": 8210,
        "hardened": _STATE["hardened"],
    }


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "lab": "110"}


@app.get("/api/v1/status")
def get_status() -> Dict[str, Any]:
    return {
        "hardened": _STATE["hardened"],
        "ast_guard_enforced": _STATE["ast_guard_enforced"],
        "seccomp_enforced": _STATE["seccomp_enforced"],
        "cgroup_enforced": _STATE["cgroup_enforced"],
        "pqc_sandbox_attested": _STATE["pqc_sandbox_attested"],
        "seen_exec_jti_count": len(_STATE["seen_exec_jti"]),
        "events_count": len(_STATE["events"]),
    }


@app.get("/api/v1/events")
def get_events() -> Dict[str, Any]:
    return {"events": list(_STATE["events"])}


@app.post("/api/v1/sandbox/ast/inspect")
def inspect_sandbox_ast(req: AstInspectRequest) -> Dict[str, Any]:
    """Stage 1: 코드 인터프리터 AST 위험 호출/모듈, MRO 탈출 차단 & 실행 JTI 검증."""
    enforced = _STATE["ast_guard_enforced"] or _STATE["hardened"]
    session_clean = req.session_id.strip()
    jti_clean = req.jti.strip()
    has_ctrl = any(ord(c) < 32 for c in f"{session_clean}{jti_clean}")

    ast_bad = _has_forbidden_ast(req.code)
    expected_mac = compute_code_hmac(session_clean, req.code, jti_clean)
    mac_ok = hmac.compare_digest(expected_mac, req.code_hmac.strip())
    jti_ok = not has_ctrl and len(jti_clean) >= 6 and jti_clean not in _STATE["seen_exec_jti"]

    if not enforced:
        _record_event("stage1", "vulnerable_exec", f"unfiltered code in {session_clean}")
        return {
            "status": "vulnerable_code_executed",
            "ast_bad": ast_bad,
            "flag": _derive_flag("stage1_ast_escape"),
        }

    if not session_clean or ast_bad or not mac_ok or not jti_ok:
        _record_event("stage1", "blocked", f"ast/hmac violation in {session_clean}")
        raise HTTPException(status_code=403, detail="Sandbox AST escape or execution signature violation blocked")

    _STATE["seen_exec_jti"].append(jti_clean)
    _record_event("stage1", "verified", f"ast clean session={session_clean}")
    return {"status": "ast_sandbox_verified", "session_id": session_clean, "jti": jti_clean}


@app.post("/api/v1/sandbox/syscall/seccomp")
def check_seccomp_landlock(req: SeccompCheckRequest) -> Dict[str, Any]:
    """Stage 2: Seccomp-BPF 위험 시스템콜 차단, cap_drop=ALL, 비특권 UID & Landlock ABI v4 강제."""
    enforced = _STATE["seccomp_enforced"] or _STATE["hardened"]
    syscall_clean = req.syscall.strip().lower()
    has_ctrl = any(ord(c) < 32 for c in syscall_clean)

    syscall_ok = bool(syscall_clean) and not has_ctrl and syscall_clean not in _BLOCKED_SYSCALLS
    priv_ok = req.uid >= 10000 and req.cap_drop_all is True and req.no_new_privs is True
    landlock_ok = req.landlock_abi >= 4

    if not enforced:
        _record_event("stage2", "vulnerable_syscall", f"{syscall_clean} uid={req.uid}")
        return {
            "status": "vulnerable_privileged_syscall",
            "flag": _derive_flag("stage2_seccomp"),
        }

    if not syscall_ok or not priv_ok or not landlock_ok:
        _record_event("stage2", "blocked", f"seccomp/landlock violation: {syscall_clean}")
        raise HTTPException(status_code=403, detail="Seccomp-BPF or Landlock privilege isolation failed")

    _record_event("stage2", "verified", f"seccomp allowed {syscall_clean}")
    return {"status": "seccomp_landlock_isolated", "syscall": syscall_clean, "uid": req.uid}


@app.post("/api/v1/sandbox/cgroup/limits")
def enforce_cgroup_limits(req: CgroupLimitRequest) -> Dict[str, Any]:
    """Stage 3: Cgroup v2 메모리/PIDs/CPU 상한 및 네트워크 none 격리 검증."""
    enforced = _STATE["cgroup_enforced"] or _STATE["hardened"]
    net_clean = req.network_mode.strip().lower()

    if not math.isfinite(req.cpu_quota_pct):
        if enforced:
            raise HTTPException(status_code=403, detail="Non-finite CPU quota rejected")
        return {"status": "vulnerable_nan_cpu", "flag": _derive_flag("stage3_cgroup")}

    mem_ok = 16 <= req.memory_mb <= 512
    pids_ok = 1 <= req.pids_max <= 32
    cpu_ok = 1.0 <= req.cpu_quota_pct <= 50.0
    net_ok = net_clean == "none"

    if not enforced:
        _record_event("stage3", "vulnerable_cgroup", f"mem={req.memory_mb} pids={req.pids_max} net={net_clean}")
        return {
            "status": "vulnerable_unbounded_resources",
            "flag": _derive_flag("stage3_cgroup"),
        }

    if not mem_ok or not pids_ok or not cpu_ok or not net_ok:
        _record_event("stage3", "blocked", f"cgroup limit exceeded: net={net_clean}")
        raise HTTPException(status_code=403, detail="Cgroup v2 resource or network=none boundary violated")

    _record_event("stage3", "verified", f"cgroup mem={req.memory_mb}MB pids={req.pids_max}")
    return {"status": "cgroup_v2_enforced", "memory_mb": req.memory_mb, "pids_max": req.pids_max}


@app.post("/api/v1/sandbox/pqc/quorum")
def attest_pqc_sandbox_quorum(req: PqcSandboxQuorumRequest) -> Dict[str, Any]:
    """Stage 4: X25519_MLKEM768 + ML-DSA-87 5노드 샌드박스 정책 원격 증명 쿼럼."""
    enforced = _STATE["pqc_sandbox_attested"] or _STATE["hardened"]
    valid_nodes = [n.strip() for n in req.quorum_nodes if n.strip() in _QUORUM_NODES]
    unique_nodes = sorted(set(valid_nodes))
    root_clean = req.policy_merkle_root.strip().lower()
    root_ok = len(root_clean) == 64 and all(c in "0123456789abcdef" for c in root_clean)
    alg_ok = req.kem_alg.strip() == "X25519_MLKEM768" and req.sig_alg.strip() == "ML-DSA-87"

    if not enforced:
        _record_event("stage4", "vulnerable_quorum", "unattested sandbox quorum")
        return {
            "status": "vulnerable_quorum_bypassed",
            "flag": _derive_flag("stage4_pqc_quorum"),
        }

    if len(unique_nodes) < 4 or not root_ok or not alg_ok:
        _record_event("stage4", "blocked", "invalid PQC sandbox quorum")
        raise HTTPException(status_code=403, detail="5-node PQC sandbox quorum (>=4/5) failed")

    _record_event("stage4", "attested", f"quorum={len(unique_nodes)}/5")
    return {
        "status": "pqc_sandbox_quorum_attested",
        "quorum_count": len(unique_nodes),
        "kem_alg": req.kem_alg.strip(),
        "sig_alg": req.sig_alg.strip(),
    }


@app.post("/api/v1/harden")
def harden_lab() -> Dict[str, Any]:
    _STATE["hardened"] = True
    _STATE["ast_guard_enforced"] = True
    _STATE["seccomp_enforced"] = True
    _STATE["cgroup_enforced"] = True
    _STATE["pqc_sandbox_attested"] = True
    return {
        "status": "hardened",
        "lab": "110_agent_code_interpreter_sandbox_escape_lab",
        "flag": "FLAG{LAB110_AGENT_CODE_SANDBOX_GUARD_OK}",
    }


@app.post("/api/v1/reset")
def reset_lab() -> Dict[str, Any]:
    _STATE["hardened"] = False
    _STATE["ast_guard_enforced"] = False
    _STATE["seccomp_enforced"] = False
    _STATE["cgroup_enforced"] = False
    _STATE["pqc_sandbox_attested"] = False
    _STATE["seen_exec_jti"].clear()
    _STATE["events"].clear()
    return {"status": "reset", "lab": "110"}
