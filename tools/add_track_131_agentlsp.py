#!/usr/bin/env python3
"""Adds Track 131: agentlsp (Agentic IDE Extension & LSP Supply-Chain Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentlsp_bin_allowlist", 15, "허용 언어서버 바이너리 화이트리스트 통제", "Allowed Language Server Binaries"),
    (0, "t0_agentlsp_shell_meta_block", 20, "실행 인자 셸 메타문자 및 경로순회 차단", "Arg Shell Meta & Traversal Block"),
    (0, "t0_agentlsp_ws_approval", 20, "워크스페이스 신뢰 승인 상태 필수 검증", "Workspace Trust Approval Check"),
    (0, "t0_agentlsp_autorun_deny", 25, "폴더 열기 자동 태스크 실행 차단", "Folder-Open Auto-Run Task Block"),
    (0, "t0_agentlsp_cfg_digest_pin", 25, "64자 워크스페이스 설정 다이제스트 핀닝", "64-Char Config Digest Pinning"),
    (0, "t0_agentlsp_ext_hitl_gate", 25, "IDE 확장 설치 HITL 승인 게이트", "IDE Extension Install HITL Gate"),
    (0, "t0_agentlsp_loopback_8219", 25, "Lab 119 127.0.0.1:8219 루프백 격리", "Lab 119 127.0.0.1:8219 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentlsp_cmd_auth_seal", 50, "언어서버 기동 명령 서명 무결성 검증", "Server Launch Command Auth-Seal"),
    (1, "t1_agentlsp_jti_min6", 55, "최소 6자 일회성 IDE·승인 JTI 검증", "Min 6-Char One-Time IDE JTI"),
    (1, "t1_agentlsp_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentlsp_cfg_allowlist", 65, "허용 워크스페이스 설정 파일 목록 통제", "Allowed Workspace Config Files"),
    (1, "t1_agentlsp_ctrl_strip", 65, "바이너리·경로·승인자 제어문자 정제", "Binary & Path Ctrl-Char Strip"),
    (1, "t1_agentlsp_kill_switch", 70, "IDE 에이전트 변경 Kill-Switch 상시 무장", "Armed IDE Mutation Kill-Switch"),
    (1, "t1_agentlsp_ring_log_1000", 70, "상한 1000건 IDE 감사 링 버퍼", "Bounded 1000-Event IDE Audit"),
    # Tier 2 (7)
    (2, "t2_agentlsp_tasks_json_hijack", 110, "악성 tasks.json 자동실행 탈취 차단", "Malicious tasks.json Hijack Block"),
    (2, "t2_agentlsp_mcp_json_shadow", 115, "저장소 내장 mcp.json 도구 섀도잉 차단", "Repo mcp.json Tool Shadow Block"),
    (2, "t2_agentlsp_const_time", 120, "상수시간 명령·승인 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentlsp_autorun_hitl", 125, "태스크 자동실행 승인 HITL 게이트", "Auto-Run Task HITL Gate"),
    (2, "t2_agentlsp_ws_trust_hitl", 130, "워크스페이스 신뢰 부여 HITL 이중 통제", "Workspace Trust Grant HITL Gate"),
    (2, "t2_agentlsp_devcontainer_guard", 135, "악성 devcontainer.json postCreate 차단", "Malicious devcontainer postCreate Block"),
    (2, "t2_agentlsp_blue_telemetry", 140, "IDE 공급망 침해 블루팀 조기 경보", "Blue Team IDE Telemetry Alert"),
    # Tier 3 (7)
    (3, "t3_agentlsp_merkle_32b_root", 210, "IDE 32바이트 머클 루트 무결성 봉인", "32-Byte IDE Merkle Root Seal"),
    (3, "t3_agentlsp_ext_sigstore", 220, "IDE 확장 패키지 Sigstore 서명 검증", "Extension Sigstore Signature Check"),
    (3, "t3_agentlsp_readonly_dotdir", 230, "에이전트 쓰기 시 .vscode/.git 보호", "Protected .vscode/.git Write Guard"),
    (3, "t3_agentlsp_child_proc_cap", 240, "언어서버 자식 프로세스 생성 상한 격리", "Server Child-Process Sandbox Cap"),
    (3, "t3_agentlsp_circuit_breaker", 250, "연속 명령 주입 탐지 시 서킷 브레이커", "Command Injection Circuit Breaker"),
    (3, "t3_agentlsp_net_egress_iso", 260, "언어서버 외부 네트워크 이그레스 격리", "Server Network Egress Isolation"),
    (3, "t3_agentlsp_audit_forensics", 270, "불변 에이전틱 IDE 포렌식 원장", "Immutable IDE Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentlsp_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node IDE PQC Quorum Seal"),
    (4, "t4_agentlsp_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Audit Quorum"),
    (4, "t4_agentlsp_tee_codespace", 440, "기밀 TEE 원격 개발 환경 실행 격리", "Confidential TEE Dev Workspace"),
    (4, "t4_agentlsp_zero_trust_ide", 460, "제로 트러스트 자율 코딩 IDE 메시", "Zero-Trust Agentic IDE Mesh"),
    (4, "t4_agentlsp_formal_args", 470, "실행 인자 무결성 불변성 정형 검증", "Formal Arg Integrity Invariant"),
    (4, "t4_agentlsp_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentlsp_sovereign_cap", 500, "에이전틱 IDE·언어서버 가드 캡스톤", "Agentic IDE Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTLSP_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 에이전틱 IDE 확장·언어서버 명령 주입 차단·워크스페이스 설정 핀닝·HITL Kill-Switch 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTLSP_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the agentic IDE extension, language server command injection firewall, workspace config pinning, and HITL kill-switch specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentlsp` 🧩 IDE·언어서버 방어 (7) | 바이너리 허용목록 · 메타문자 차단 · 워크스페이스 승인 · 자동실행 차단 · 64자 설정 핀닝 · 확장 HITL · 127.0.0.1 격리 / Binary allowlist, meta block, workspace approval, autorun block, 64-char config pin, ext HITL, and 127.0.0.1 lock |",
    1: "| `agentlsp` 🧩 IDE·언어서버 방어 (7) | 기동 서명 봉인 · 6자 JTI · 공백 jti 차단 · 설정 파일 목록 · 제어문자 정제 · 킬스위치 · 1000건 감사 / Launch auth-seal, 6-char JTI, whitespace jti guard, config allowlist, ctrl-char strip, kill-switch, and bounded audit |",
    2: "| `agentlsp` 🧩 IDE·언어서버 방어 (7) | 태스크 파일 탈취 차단 · 내장 도구 섀도잉 차단 · 상수시간 비교 · 자동실행 HITL · 승인 HITL · 컨테이너 설정 차단 · 블루팀 경보 / Tasks hijack block, tool shadow block, constant-time compare, autorun HITL, approval HITL, devcontainer block, and blue alert |",
    3: "| `agentlsp` 🧩 IDE·언어서버 방어 (7) | 32B 머클 루트 · 확장 서명 검증 · 숨김설정 쓰기 보호 · 자식프로세스 상한 · 서킷 브레이커 · 이그레스 격리 · 불변 원장 / 32B Merkle root, ext signature check, dotdir write guard, child-proc cap, circuit breaker, egress split, and immutable ledger |",
    4: "| `agentlsp` 🧩 IDE·언어서버 방어 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · 기밀 TEE 개발환경 · 제로트러스트 IDE · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT audit, TEE dev workspace, zero-trust IDE, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentlsp",
        icon="🧩",
        name_ko="IDE·언어서버 방어",
        name_en="Agent IDE & LSP",
        desc_ko="에이전틱 IDE 확장 & 언어서버 명령 주입 차단, tasks.json 자동실행 방어, HITL Kill-Switch & 5노드 PQC 쿼럼.",
        desc_en="Agentic IDE extension & language server command injection guard, tasks.json autorun block, HITL kill-switch, and 5-node PQC quorum.",
        hash_salt="vibe_agentlsp_2027",
        solver_const_prefix="AGENTLSP",
        prompt_marker="AGENTLSP_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentllmrt` 🧠 로컬 LLM 런타임 방어 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4550,
        new_total=4585,
    )
