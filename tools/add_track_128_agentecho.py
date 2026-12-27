#!/usr/bin/env python3
"""Adds Track 128: agentecho (Agent Swarm Echo-Chamber & Hallucination Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentecho_dag_acyclic", 15, "스웜 메시지 비순환 그래프(DAG) 검증", "Swarm Message DAG Acyclic Check"),
    (0, "t0_agentecho_self_cite_block", 20, "자기 인용 증폭(Self-Citation) 차단", "Self-Citation Loop Block"),
    (0, "t0_agentecho_hop_depth_3", 20, "최대 중계 홉 깊이 3단계 상한 강제", "Max 3-Hop Relay Depth Cap"),
    (0, "t0_agentecho_multi_family", 25, "최소 2개 이종 모델 계열 교차 검증", "Min 2 Model Families Cross-Check"),
    (0, "t0_agentecho_indep_evidence", 25, "독립 외부 근거(Evidence) 필수 첨부", "Independent Evidence Requirement"),
    (0, "t0_agentecho_finite_score", 25, "유한 합의 점수(NaN/Inf 차단) 검증", "Finite Consensus Score Guard"),
    (0, "t0_agentecho_loopback_8216", 25, "Lab 116 127.0.0.1:8216 루프백 격리", "Lab 116 127.0.0.1:8216 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentecho_prov_seal", 50, "스웜 메시지 출처 암호화 서명 무결성", "Swarm Provenance Auth-Seal"),
    (1, "t1_agentecho_jti_min6", 55, "최소 6자 일회성 출처·승인 JTI 검증", "Min 6-Char One-Time Echo JTI"),
    (1, "t1_agentecho_ws_jti_strip", 60, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentecho_min_agree_080", 65, "이종 모델 합의 점수 >= 0.80 하한 강제", "Min 0.80 Consensus Score Floor"),
    (1, "t1_agentecho_ctrl_strip", 65, "메시지·승인자 NUL/제어문자 정제", "Msg & Approver Ctrl-Char Strip"),
    (1, "t1_agentecho_kill_switch", 70, "스웜 전역 커밋 Kill-Switch 상시 무장", "Armed Swarm Commit Kill-Switch"),
    (1, "t1_agentecho_ring_log_1000", 70, "상한 1000건 에코챔버 감사 링 버퍼", "Bounded 1000-Event Echo Audit"),
    # Tier 2 (7)
    (2, "t2_agentecho_dup_ancestor", 110, "중복 조상 ID 위조 체인 탐지 차단", "Duplicate Ancestor Chain Block"),
    (2, "t2_agentecho_family_allowlist", 115, "인가 모델 계열 화이트리스트 통제", "Authorized Model Family Allowlist"),
    (2, "t2_agentecho_const_time", 120, "상수시간 출처·승인 다이제스트 비교", "Constant-Time Digest Comparison"),
    (2, "t2_agentecho_quarantine_gate", 125, "오염 스웜 격리(quarantine) HITL 게이트", "Swarm Quarantine HITL Gate"),
    (2, "t2_agentecho_memory_commit_gate", 130, "전역 메모리 커밋 HITL 이중 통제", "Global Memory Commit HITL Gate"),
    (2, "t2_agentecho_policy_bcast_gate", 135, "스웜 정책 브로드캐스트 서명 인가", "Policy Broadcast Signed Gate"),
    (2, "t2_agentecho_blue_telemetry", 140, "집단 환각 증폭 블루팀 조기 경보", "Blue Team Echo Telemetry Alert"),
    # Tier 3 (7)
    (3, "t3_agentecho_merkle_32b_root", 210, "스웜 32바이트 머클 루트 무결성 봉인", "32-Byte Swarm Merkle Root Seal"),
    (3, "t3_agentecho_entropy_damp", 220, "반복 구문 엔트로피 급락 감쇠 필터", "Repetitive Phrase Entropy Damper"),
    (3, "t3_agentecho_ephemeral_ctx", 230, "세션별 단기 컨텍스트 격리 분리", "Per-Session Context Isolation"),
    (3, "t3_agentecho_drift_revoke", 240, "합의 붕괴 탐지 시 자동 롤백 취소", "Consensus Collapse Auto-Revoke"),
    (3, "t3_agentecho_circuit_breaker", 250, "연속 환각 전파 시 자율 서킷 브레이커", "Echo Drift Circuit Breaker"),
    (3, "t3_agentecho_tenant_isolation", 260, "테넌트별 스웜 합의 원장 격리", "Per-Tenant Swarm Ledger Split"),
    (3, "t3_agentecho_audit_forensics", 270, "불변 멀티에이전트 에코 포렌식 원장", "Immutable Echo Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentecho_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Echo PQC Quorum Seal"),
    (4, "t4_agentecho_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 원장 봉인", "4-of-5 BFT Audit Quorum"),
    (4, "t4_agentecho_tee_arbiter", 440, "기밀 TEE 합의 중재자 실행 격리", "Confidential TEE Consensus Arbiter"),
    (4, "t4_agentecho_zero_trust_swarm", 460, "제로 트러스트 자율 스웜 메시", "Zero-Trust Autonomous Swarm Mesh"),
    (4, "t4_agentecho_formal_dag", 470, "DAG 비순환 불변성 정형 검증", "Formal Acyclic DAG Invariant"),
    (4, "t4_agentecho_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentecho_sovereign_cap", 500, "멀티에이전트 에코챔버 가드 캡스톤", "Swarm Echo-Chamber Guard Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTECHO_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 멀티에이전트 스웜 에코챔버 방화벽·이종 모델 교차 검증·HITL 메모리 커밋 통제 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTECHO_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the multi-agent swarm echo-chamber guard, cross-model consensus, and HITL memory commit specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentecho` 🔁 에코챔버 방어 (7) | 비순환 DAG · 자기인용 차단 · 3홉 상한 · 이종 모델 교차 · 외부 근거 필수 · 유한 점수 · 127.0.0.1 격리 / Acyclic DAG, self-cite block, 3-hop cap, multi-family check, external evidence, finite score, and 127.0.0.1 lock |",
    1: "| `agentecho` 🔁 에코챔버 방어 (7) | 출처 서명 봉인 · 6자 JTI · 공백 jti 차단 · 0.80 합의 하한 · 제어문자 정제 · 킬스위치 · 1000건 감사 / Provenance auth-seal, 6-char JTI, whitespace jti guard, 0.80 floor, ctrl-char strip, kill-switch, and bounded audit |",
    2: "| `agentecho` 🔁 에코챔버 방어 (7) | 중복 조상 차단 · 모델 허용목록 · 상수시간 비교 · 격리 게이트 · 메모리 커밋 HITL · 정책 서명 · 블루팀 경보 / Dup ancestor block, family allowlist, constant-time compare, isolation gate, commit HITL, signed policy, and blue alert |",
    3: "| `agentecho` 🔁 에코챔버 방어 (7) | 32B 머클 루트 · 반복 구문 감쇠 · 세션 컨텍스트 격리 · 붕괴 자동취소 · 서킷 브레이커 · 테넌트 격리 · 불변 원장 / 32B Merkle root, repetition damper, session context split, collapse revoke, circuit breaker, tenant split, and immutable ledger |",
    4: "| `agentecho` 🔁 에코챔버 방어 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 중재자 · 제로트러스트 메시 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT audit, TEE arbiter, zero-trust mesh, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentecho",
        icon="🔁",
        name_ko="에코챔버 방어",
        name_en="Agent Echo Guard",
        desc_ko="멀티에이전트 스웜 순환 참조·자기인용 증폭 차단, 이종 모델 독립 교차 합의, HITL Kill-Switch & 5노드 PQC 쿼럼.",
        desc_en="Multi-agent swarm cycle & self-citation guard, cross-model consensus, HITL kill-switch, and 5-node PQC quorum.",
        hash_salt="vibe_agentecho_2026",
        solver_const_prefix="AGENTECHO",
        prompt_marker="AGENTECHO_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentcron` ⏰ 자율 크론 지속성 방어 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4445,
        new_total=4480,
    )
