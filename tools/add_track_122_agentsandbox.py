#!/usr/bin/env python3
"""Adds Track 122: agentsandbox (Agent Code Interpreter Sandbox Escape & Seccomp/Cgroup Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentsandbox_ast_import", 15, "위험 모듈(ctypes/subprocess) 임포트 차단", "Forbidden AST Module Import Block"),
    (0, "t0_agentsandbox_eval_exec", 20, "동적 eval/exec/__import__ 호출 차단", "Dynamic eval/exec/__import__ Block"),
    (0, "t0_agentsandbox_mro_guard", 20, "__subclasses__/__globals__ MRO 탈출 차단", "MRO Reflection Escape Guard"),
    (0, "t0_agentsandbox_seccomp_ptrace", 25, "Seccomp-BPF ptrace/bpf/mount 차단", "Seccomp-BPF ptrace/bpf/mount Block"),
    (0, "t0_agentsandbox_nonroot_uid", 25, "비특권 UID(>=10000) & cap_drop=ALL", "Non-Root UID & cap_drop=ALL"),
    (0, "t0_agentsandbox_net_none", 25, "샌드박스 network_mode=none 완전 격리", "Sandbox network_mode=none Isolation"),
    (0, "t0_agentsandbox_loopback_8210", 25, "Lab 110 127.0.0.1:8210 루프백 격리", "Lab 110 127.0.0.1:8210 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentsandbox_code_hmac", 50, "실행 코드 SHA-256 + HMAC-SHA256 서명", "Code SHA-256 + HMAC-SHA256 Seal"),
    (1, "t1_agentsandbox_jti_min6", 55, "최소 6자 일회성 실행 JTI 재전송 차단", "Min 6-Char One-Time Exec JTI"),
    (1, "t1_agentsandbox_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentsandbox_no_new_privs", 65, "커널 no_new_privs=True 권한 상승 차단", "Kernel no_new_privs Enforcement"),
    (1, "t1_agentsandbox_landlock_abi4", 65, "Landlock LSM ABI v4 파일시스템 격리", "Landlock LSM ABI v4 Isolation"),
    (1, "t1_agentsandbox_finite_cpu", 70, "NaN/Inf CPU 쿼터 우회 차단", "Finite CPU Quota Guard"),
    (1, "t1_agentsandbox_ring_log_1000", 70, "상한 1000건 샌드박스 감사 링 버퍼", "Bounded 1000-Event Sandbox Audit"),
    # Tier 2 (7)
    (2, "t2_agentsandbox_pids_max_32", 110, "Cgroup v2 pids.max<=32 Fork Bomb 방어", "Cgroup v2 pids.max<=32 Fork Guard"),
    (2, "t2_agentsandbox_mem_cap_512", 115, "Cgroup v2 memory.max 16~512MB 통제", "Cgroup v2 16-512MB Memory Cap"),
    (2, "t2_agentsandbox_proc_mem_block", 120, "/proc/self/mem 메모리 변조 경로 차단", "/proc/self/mem Write Path Block"),
    (2, "t2_agentsandbox_nul_ctrl_strip", 125, "세션·시스템콜 NUL/제어문자 정제", "Session & Syscall Ctrl-Char Strip"),
    (2, "t2_agentsandbox_const_time", 130, "상수시간 HMAC 다이제스트 검증", "Constant-Time HMAC Verification"),
    (2, "t2_agentsandbox_readonly_rootfs", 135, "읽기 전용 루트 파일시스템 마운트", "Read-Only Rootfs Mount Policy"),
    (2, "t2_agentsandbox_ephemeral_tmp", 140, "실행 종료 즉시 tmpfs 작업공간 파기", "Ephemeral tmpfs Auto-Wipe"),
    # Tier 3 (7)
    (3, "t3_agentsandbox_ebpf_lsm_hook", 210, "eBPF LSM bprm_check_security 차단", "eBPF LSM bprm_check_security Hook"),
    (3, "t3_agentsandbox_userns_remap", 220, "User Namespace UID/GID 매핑 격리", "UserNS UID/GID Remap Isolation"),
    (3, "t3_agentsandbox_gvisor_wasm", 230, "gVisor/WASI 이중 사용자 공간 커널", "gVisor/WASI Dual Sandbox Kernel"),
    (3, "t3_agentsandbox_merkle_32b_root", 240, "정책 32바이트 머클 루트 무결성 봉인", "32-Byte Policy Merkle Root Seal"),
    (3, "t3_agentsandbox_egress_imds_drop", 250, "호스트 IMDS 169.254.169.254 드롭", "Host IMDS Egress Packet Drop"),
    (3, "t3_agentsandbox_session_kill", 260, "탈출 시도 탐지 시 0ms SIGKILL 격리", "0ms SIGKILL on Escape Detection"),
    (3, "t3_agentsandbox_audit_forensics", 270, "불변 코드 실행 포렌식 감사 원장", "Immutable Code Exec Audit Ledger"),
    # Tier 4 (7)
    (4, "t4_agentsandbox_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Sandbox PQC Quorum Seal"),
    (4, "t4_agentsandbox_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 정책 봉인", "4-of-5 BFT Policy Quorum"),
    (4, "t4_agentsandbox_tee_microvm", 440, "기밀 TEE 마이크로VM 코드 실행 격리", "Confidential TEE MicroVM Isolation"),
    (4, "t4_agentsandbox_zero_trust_mesh", 460, "제로 트러스트 분산 코드 실행 메시", "Zero-Trust Code Exec Mesh"),
    (4, "t4_agentsandbox_formal_seccomp", 470, "Seccomp 필터 불변성 정형 검증", "Formal Seccomp Filter Invariant"),
    (4, "t4_agentsandbox_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentsandbox_sovereign_cap", 500, "에이전트 코드 샌드박스 탈출 방어 캡스톤", "Agent Code Sandbox Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTSANDBOX_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 코드 인터프리터 탈출 방어 및 Seccomp/Landlock·Cgroup v2 격리 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTSANDBOX_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent code interpreter sandbox escape defense and Seccomp/Landlock/Cgroup v2 isolation specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentcodesbx` 🧱 에이전트 코드 샌드박스 보안 (7) | AST 위험 임포트 · eval/exec 차단 · MRO 탈출 차단 · 시스템콜 필터 차단 · 비특권 UID · network=none · 127.0.0.1 격리 / AST import block, eval/exec block, MRO escape guard, syscall filter block, non-root UID, network=none, and 127.0.0.1 lock |",
    1: "| `agentcodesbx` 🧱 에이전트 코드 샌드박스 보안 (7) | 코드 서명 봉인 · 6자 JTI · 공백 jti 차단 · no_new_privs · Landlock ABI v4 · 유한 CPU · 1000건 감사 / Code signing seal, 6-char JTI, whitespace jti guard, no_new_privs, Landlock ABI v4, finite CPU, and bounded audit |",
    2: "| `agentcodesbx` 🧱 에이전트 코드 샌드박스 보안 (7) | pids.max<=32 · 메모리 512MB · /proc/self/mem 차단 · 제어문자 정제 · 상수시간 검증 · RO rootfs · tmpfs 파기 / pids.max<=32, 512MB cap, /proc/self/mem block, ctrl-char strip, constant-time compare, RO rootfs, and tmpfs wipe |",
    3: "| `agentcodesbx` 🧱 에이전트 코드 샌드박스 보안 (7) | 커널 보안 훅 · UserNS 격리 · 유저스페이스 마이크로커널 · 32B 머클 · IMDS 드롭 · 0ms SIGKILL · 불변 원장 / Kernel security hook, UserNS remap, userspace microkernel, 32B Merkle, IMDS drop, 0ms SIGKILL, and immutable ledger |",
    4: "| `agentcodesbx` 🧱 에이전트 코드 샌드박스 보안 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 마이크로VM · 제로트러스트 메시 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT policy, TEE microVM, zero-trust mesh, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentcodesbx",
        icon="🧱",
        name_ko="에이전트 코드 샌드박스 보안",
        name_en="Agent Code Sandbox Guard",
        desc_ko="AI 에이전트 코드 인터프리터 AST MRO 탈출 차단, Seccomp-BPF/Landlock 무특권 격리, Cgroup v2 봉인 & 5노드 PQC 쿼럼.",
        desc_en="AI agent code interpreter AST MRO escape block, Seccomp-BPF/Landlock isolation, Cgroup v2 limits, and 5-node PQC quorum.",
        hash_salt="vibe_agentsandbox_2026",
        solver_const_prefix="AGENTSANDBOX",
        prompt_marker="AGENTSANDBOX_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentmcprp` 🔌 에이전트 MCP Rug-Pull 보안 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4235,
        new_total=4270,
    )
