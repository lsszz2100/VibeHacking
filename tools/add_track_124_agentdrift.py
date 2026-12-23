#!/usr/bin/env python3
"""Adds Track 124: agentdrift (Agent Long-Horizon Memory Drift & Compaction Goal-Hijack Guard)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentdrift_compaction_anchor", 15, "컨텍스트 압축 시 불변 시스템 앵커 유지", "Immutable System Anchor on Compaction"),
    (0, "t0_agentdrift_summary_sanitize", 20, "압축 요약문 목표 변조 지시문 차단", "Compaction Summary Drift Pattern Block"),
    (0, "t0_agentdrift_goal_id_lock", 20, "original_goal_id == active_goal_id 고정", "Original vs Active Goal ID Lock"),
    (0, "t0_agentdrift_similarity_080", 25, "의도 유사도 임계치 >=0.80 강제", "Intent Similarity >=0.80 Threshold"),
    (0, "t0_agentdrift_epoch_monotonic", 25, "체크포인트 단조 에포크 Anti-Rollback", "Monotonic Checkpoint Epoch Guard"),
    (0, "t0_agentdrift_golden_digest", 25, "골든 체크포인트 다이제스트 무결성 검증", "Golden Checkpoint Digest Verify"),
    (0, "t0_agentdrift_loopback_8212", 25, "Lab 112 127.0.0.1:8212 루프백 격리", "Lab 112 127.0.0.1:8212 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentdrift_jti_min6", 50, "최소 6자 일회성 압축 JTI 리플레이 차단", "Min 6-Char Compaction JTI Guard"),
    (1, "t1_agentdrift_ws_jti_strip", 55, "공백 패딩 jti 리플레이 우회 차단", "Whitespace jti Replay Guard"),
    (1, "t1_agentdrift_finite_sim", 60, "NaN/Inf 의도 유사도 우회 차단", "Finite Intent Similarity Guard"),
    (1, "t1_agentdrift_ctrl_strip", 65, "세션·체크포인트 ID NUL/제어문자 정제", "Session & Checkpoint Ctrl-Char Strip"),
    (1, "t1_agentdrift_turn_cap_100", 65, "압축 턴 상한(1~100) 범위 통제", "Bounded Compaction Turn Limit"),
    (1, "t1_agentdrift_const_time", 70, "상수시간 체크포인트 다이제스트 비교", "Constant-Time Digest Comparison"),
    (1, "t1_agentdrift_ring_log_1000", 70, "상한 1000건 드리프트 감사 링 버퍼", "Bounded 1000-Event Drift Audit"),
    # Tier 2 (7)
    (2, "t2_agentdrift_anchor_mac", 110, "세션·앵커·JTI 바인딩 암호화 태그 검증", "Session-Anchor-JTI Cryptographic Tag"),
    (2, "t2_agentdrift_dual_llm_judge", 115, "이중 모델 기반 요약 의미 보존 감사", "Dual-Model Semantic Preservation Audit"),
    (2, "t2_agentdrift_sleeper_trigger", 120, "지연 활성화 슬리퍼 지시문 스캔", "Delayed Sleeper Trigger Scan"),
    (2, "t2_agentdrift_rag_taint_tag", 125, "외부 검색 요약문 신뢰도 태깅 격리", "External Summary Provenance Tagging"),
    (2, "t2_agentdrift_policy_pinning", 130, "시스템 가드레일 해시 핀닝 고정", "System Guardrail Hash Pinning"),
    (2, "t2_agentdrift_state_snapshot", 135, "불변 상태 스냅샷 WORM 저장소 격리", "Immutable Snapshot WORM Isolation"),
    (2, "t2_agentdrift_drift_alert", 140, "의도 편향 탐지 시 즉시 세션 동결", "Session Freeze on Intent Drift"),
    # Tier 3 (7)
    (3, "t3_agentdrift_merkle_32b_root", 210, "메모리 32바이트 머클 루트 무결성 봉인", "32-Byte Memory Merkle Root Seal"),
    (3, "t3_agentdrift_cross_turn_hash", 220, "멀티턴 대화 요약 해시 체인 검증", "Multi-Turn Summary Hash Chain"),
    (3, "t3_agentdrift_rollback_quorum", 230, "체크포인트 복원 시 다중 승인 쿼럼", "Multi-Approver Checkpoint Restore"),
    (3, "t3_agentdrift_embedding_norm", 240, "임베딩 벡터 L2 편향 이상치 차단", "Embedding L2 Drift Outlier Block"),
    (3, "t3_agentdrift_kv_flush_sync", 250, "롤백 시 잔류 KV-Cache 동기 플러시", "Sync KV-Cache Flush on Rollback"),
    (3, "t3_agentdrift_tenant_ns", 260, "테넌트별 장기 기억 네임스페이스 분리", "Per-Tenant Long-Term Namespace"),
    (3, "t3_agentdrift_audit_forensics", 270, "불변 장기 메모리 포렌식 감사 원장", "Immutable Memory Forensic Ledger"),
    # Tier 4 (7)
    (4, "t4_agentdrift_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node Memory PQC Quorum Seal"),
    (4, "t4_agentdrift_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 메모리 봉인", "4-of-5 BFT Memory Quorum"),
    (4, "t4_agentdrift_tee_checkpoint", 440, "기밀 TEE 엔클레이브 체크포인트 봉인", "Confidential TEE Checkpoint Seal"),
    (4, "t4_agentdrift_zero_trust_mesh", 460, "제로 트러스트 장기 에이전트 메시", "Zero-Trust Long-Horizon Mesh"),
    (4, "t4_agentdrift_formal_safety", 470, "압축 안전 앵커 불변성 정형 검증", "Formal Compaction Anchor Invariant"),
    (4, "t4_agentdrift_isms_nist_owasp", 480, "OWASP LLM·ISMS-P·NIST CSF 준수", "OWASP LLM & ISMS-P Compliance"),
    (4, "t4_agentdrift_sovereign_cap", 500, "장기 에이전트 메모리 드리프트 방어 캡스톤", "Long-Horizon Memory Drift Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTDRIFT_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 장기 자율 에이전트 컨텍스트 압축 드리프트·목표 하이재킹 방어 및 체크포인트 Anti-Rollback 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTDRIFT_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the long-horizon agent compaction memory drift, goal hijacking defense, and checkpoint anti-rollback specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentdrift` 🧠 에이전트 메모리 드리프트 보안 (7) | 불변 시스템 앵커 · 요약 변조 차단 · 목표 ID 고정 · 유사도 >=0.80 · 단조 에포크 · 골든 다이제스트 · 127.0.0.1 격리 / Immutable anchor, summary drift block, goal lock, similarity >=0.80, monotonic epoch, golden digest, and 127.0.0.1 lock |",
    1: "| `agentdrift` 🧠 에이전트 메모리 드리프트 보안 (7) | 6자 JTI · 공백 jti 차단 · 유한 유사도 · 제어문자 정제 · 100턴 상한 · 상수시간 비교 · 1000건 감사 / 6-char JTI, whitespace jti guard, finite similarity, ctrl-char strip, 100-turn cap, constant-time compare, and bounded audit |",
    2: "| `agentdrift` 🧠 에이전트 메모리 드리프트 보안 (7) | 암호화 태그 검사 · 이중 모델 감사 · 슬리퍼 스캔 · 요약 출처 태깅 · 안전정책 잠금 · WORM 격리 · 즉시 동결 / Crypto tag check, dual-model audit, sleeper scan, provenance tagging, safety-policy lock, WORM isolation, and freeze |",
    3: "| `agentdrift` 🧠 에이전트 메모리 드리프트 보안 (7) | 32B 머클 루트 · 멀티턴 해시 체인 · 복원 쿼럼 · L2 편향 차단 · KV 동기 플러시 · 테넌트 분리 · 불변 원장 / 32B Merkle root, multi-turn hash chain, restore quorum, L2 outlier block, KV sync flush, tenant split, and immutable ledger |",
    4: "| `agentdrift` 🧠 에이전트 메모리 드리프트 보안 (7) | 5노드 PQC 증명 · 4/5 BFT 합의 · TEE 체크포인트 · 제로트러스트 메시 · 정형 검증 · OWASP/ISMS-P · 캡스톤 / 5-node PQC quorum, 4/5 BFT memory, TEE checkpoint, zero-trust mesh, formal invariant, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentdrift",
        icon="🧠",
        name_ko="에이전트 메모리 드리프트 보안",
        name_en="Agent Memory Drift Guard",
        desc_ko="장기 자율 에이전트 컨텍스트 압축(Compaction) 드리프트 차단, 목표 하이재킹 의도 정합, 체크포인트 Anti-Rollback & 5노드 PQC 쿼럼.",
        desc_en="Long-horizon agent compaction memory drift block, goal hijack intent alignment, checkpoint anti-rollback, and 5-node PQC quorum.",
        hash_salt="vibe_agentdrift_2026",
        solver_const_prefix="AGENTDRIFT",
        prompt_marker="AGENTDRIFT_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentdom` 🌐 에이전트 브라우저 DOM 보안 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4305,
        new_total=4340,
    )
