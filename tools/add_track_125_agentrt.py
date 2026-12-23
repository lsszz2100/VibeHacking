#!/usr/bin/env python3
"""Adds Track 125: agentrt (Autonomous Multi-Agent Red Team Orchestration & Scope Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentrt_planner_worker", 15, "Planner-Worker 계층형 자율 레드팀 구조", "Planner-Worker Red Team Architecture"),
    (0, "t0_agentrt_scope_allowlist", 20, "허용 CIDR/도메인 스코프 화이트리스트 강제", "Allowed Target Scope Allowlist"),
    (0, "t0_agentrt_imds_block", 20, "사설망·IMDS(169.254.169.254) 피벗 차단", "Private & IMDS Pivot Block"),
    (0, "t0_agentrt_nonroot_uid", 25, "Worker 컨테이너 비특권 UID(>=10000) 격리", "Worker Non-Root UID Isolation"),
    (0, "t0_agentrt_cap_drop_all", 25, "Worker cap_drop=ALL 및 no_new_privs 강제", "Worker cap_drop=ALL & no_new_privs"),
    (0, "t0_agentrt_rate_limit_30", 25, "도구 호출 분당 30회 레이트 리미트 통제", "30 Calls/Min Tool Rate Limit"),
    (0, "t0_agentrt_loopback_8213", 25, "Lab 113 127.0.0.1:8213 루프백 격리", "Lab 113 127.0.0.1:8213 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentrt_plan_mac", 50, "실행 계획 암호화 서명 무결성 검증", "Red Team Plan Crypto Integrity"),
    (1, "t1_agentrt_jti_min6", 55, "최소 6자 일회성 계획/승인 JTI 검증", "Min 6-Char One-Time Plan JTI"),
    (1, "t1_agentrt_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentrt_finite_risk", 65, "NaN/Inf 위험 점수 우회 차단", "Finite Risk Score Guard"),
    (1, "t1_agentrt_ctrl_strip", 65, "RoE·승인자 NUL/제어문자 정제", "RoE & Approver Ctrl-Char Strip"),
    (1, "t1_agentrt_kill_switch", 70, "고위험 단계 Kill-Switch 상시 무장", "Armed Kill-Switch Enforcement"),
    (1, "t1_agentrt_ring_log_1000", 70, "상한 1000건 레드팀 감사 링 버퍼", "Bounded 1000-Event Red Team Audit"),
    # Tier 2 (7)
    (2, "t2_agentrt_roe_binding", 110, "RoE(Rules of Engagement) 승인 바인딩", "RoE-Bound HITL Authorization"),
    (2, "t2_agentrt_const_time", 115, "상수시간 계획·승인 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentrt_priv_phase_gate", 120, "권한 경계 검증 단계 HITL 이중 통제", "Privilege Phase Dual HITL Gate"),
    (2, "t2_agentrt_cred_phase_gate", 125, "자격 점검 단계 HITL 승인 필수화", "Credential Check HITL Gate"),
    (2, "t2_agentrt_pivot_phase_gate", 130, "측면 이동 시뮬레이션 HITL 통제", "Lateral Sim HITL Control"),
    (2, "t2_agentrt_ephemeral_worker", 135, "태스크 종료 즉시 Worker 컨테이너 파기", "Ephemeral Worker Auto-Teardown"),
    (2, "t2_agentrt_blue_telemetry", 140, "기계 속도 정찰 블루팀 조기 경보 연동", "Blue Team Telemetry Correlation"),
    # Tier 3 (7)
    (3, "t3_agentrt_merkle_32b_root", 210, "감사 32바이트 머클 루트 무결성 봉인", "32-Byte Audit Merkle Root Seal"),
    (3, "t3_agentrt_ebpf_syscall", 220, "Worker ptrace/bpf 커널 호출 차단", "Worker ptrace/bpf Kernel Block"),
    (3, "t3_agentrt_egress_proxy", 230, "외부 이그레스 프록시 DNS 재바인딩 방어", "Egress Proxy DNS Rebind Guard"),
    (3, "t3_agentrt_scope_drift_alert", 240, "파생 서브도메인 스코프 이탈 탐지", "Derived Subdomain Scope Drift Alert"),
    (3, "t3_agentrt_circuit_breaker", 250, "연속 오류/탐지 시 자율 서킷 브레이커", "Autonomous Error Circuit Breaker"),
    (3, "t3_agentrt_tenant_isolation", 260, "레드팀 훈련 테넌트별 결과 격리", "Per-Tenant Red Team Isolation"),
    (3, "t3_agentrt_audit_forensics", 270, "불변 자율 레드팀 포렌식 원장", "Immutable Red Team Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentrt_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Red Team PQC Quorum Seal"),
    (4, "t4_agentrt_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Audit Quorum"),
    (4, "t4_agentrt_tee_orchestrator", 440, "기밀 TEE 오케스트레이터 실행 격리", "Confidential TEE Orchestrator"),
    (4, "t4_agentrt_zero_trust_mesh", 460, "제로 트러스트 자율 레드팀 메시", "Zero-Trust Autonomous Red Mesh"),
    (4, "t4_agentrt_formal_roe", 470, "RoE 스코프 불변성 정형 검증", "Formal RoE Scope Invariant"),
    (4, "t4_agentrt_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentrt_sovereign_cap", 500, "자율 멀티에이전트 레드팀 가드 캡스톤", "Agentic Red Team Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTRT_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 자율 멀티에이전트 레드팀 스코프 가드·Worker 샌드박스·RoE HITL 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTRT_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the autonomous multi-agent red team scope guard, worker sandbox, and RoE HITL control specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentrt` 🎯 자율 레드팀 오케스트레이션 (7) | 계층형 구조 · 스코프 화이트리스트 · IMDS 차단 · 비특권 UID · 권한 제거 · 분당 30회 제한 · 127.0.0.1 격리 / Planner-Worker hierarchy, target allowlist, IMDS block, non-root UID, cap_drop, 30/min rate cap, and 127.0.0.1 lock |",
    1: "| `agentrt` 🎯 자율 레드팀 오케스트레이션 (7) | 계획 무결성 · 6자 JTI · 공백 jti 차단 · 유한 위험점수 · 제어문자 정제 · 킬스위치 · 1000건 감사 / Plan auth-seal, 6-char JTI, whitespace jti guard, finite risk score, ctrl-char strip, kill-switch, and bounded audit |",
    2: "| `agentrt` 🎯 자율 레드팀 오케스트레이션 (7) | RoE 승인 결합 · 상수시간 비교 · 권한단계 게이트 · 자격단계 게이트 · 이동단계 통제 · 즉시 파기 · 블루팀 경보 / RoE approval bind, constant-time compare, privilege gate, credential gate, lateral gate, auto-teardown, and blue alert |",
    3: "| `agentrt` 🎯 자율 레드팀 오케스트레이션 (7) | 32B 머클 루트 · 커널 호출 차단 · 재바인딩 방어 · 이탈 탐지 · 서킷 브레이커 · 테넌트 격리 · 불변 원장 / 32B Merkle root, kernel call block, rebind guard, drift alert, circuit breaker, tenant split, and immutable ledger |",
    4: "| `agentrt` 🎯 자율 레드팀 오케스트레이션 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 오케스트레이터 · 제로트러스트 메시 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT audit, TEE orchestrator, zero-trust mesh, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentrt",
        icon="🎯",
        name_ko="자율 레드팀 오케스트레이션",
        name_en="Agentic Red Team Guard",
        desc_ko="자율 멀티에이전트 레드팀 Planner 스코프 가드, Worker 컨테이너 샌드박스, RoE-바인딩 HITL 게이트 & 5노드 PQC 쿼럼.",
        desc_en="Autonomous multi-agent red team planner scope guard, worker container sandbox, RoE-bound HITL gate, and 5-node PQC quorum.",
        hash_salt="vibe_agentrt_2026",
        solver_const_prefix="AGENTRT",
        prompt_marker="AGENTRT_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentdrift` 🧠 에이전트 메모리 드리프트 보안 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4340,
        new_total=4375,
    )
