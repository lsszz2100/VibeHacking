#!/usr/bin/env python3
"""Adds Track 115: agentragzt (AI Agent RAG Zero-Trust & Long-Term Memory Provenance)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentragzt_provenance_hmac", 15, "벡터 DB 인제스천 HMAC-SHA256 프로비넌스 검증", "Vector DB Ingestion HMAC Provenance Check"),
    (0, "t0_agentragzt_tenant_chunk_bind", 20, "문서-청크 테넌트 네임스페이스 고정", "Document-Chunk Tenant Namespace Binding"),
    (0, "t0_agentragzt_ipi_system_block", 20, "인제스천 <system> 태그 IPI 페이로드 차단", "Ingestion <system> Tag IPI Block"),
    (0, "t0_agentragzt_html_comment_ipi", 25, "HTML 주석 은닉 프롬프트 주입 탐지", "HTML Comment Hidden Prompt Injection"),
    (0, "t0_agentragzt_score_finite_cap", 25, "유사도 스코어 NaN/Inf 및 0~1 범위 강제", "Similarity Score Finite & [0,1] Cap"),
    (0, "t0_agentragzt_ttl_upper_bound", 25, "장기 메모리 TTL 86,400초 상한 통제", "Long-Term Memory 86,400s TTL Cap"),
    (0, "t0_agentragzt_loopback_8203_lock", 25, "Lab 103 127.0.0.1:8203 루프백 격리", "Lab 103 127.0.0.1:8203 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentragzt_cross_tenant_acl", 50, "멀티테넌트 벡터 검색 ACL 격리", "Multi-Tenant Vector Retrieval ACL Guard"),
    (1, "t1_agentragzt_clearance_tier_chk", 55, "사용자 보안 등급-문서 기밀 등급 대조", "User Clearance vs Document Classification"),
    (1, "t1_agentragzt_embed_norm_guard", 60, "적대적 임베딩 노름 비율(0.5~1.25) 방어", "Adversarial Embedding Norm Ratio Guard"),
    (1, "t1_agentragzt_constant_time_cmp", 65, "hmac.compare_digest 상수시간 서명 비교", "Constant-Time Provenance Digest Compare"),
    (1, "t1_agentragzt_assistant_role_ban", 65, "메모리 내 assistant: 역할 사칭 차단", "Memory assistant: Role Spoofing Block"),
    (1, "t1_agentragzt_quarantine_index", 70, "오염 의심 청크 격리 인덱스 분리", "Suspected Poisoned Chunk Quarantine Pool"),
    (1, "t1_agentragzt_bounded_event_log", 70, "감사 이벤트 deque(maxlen=1000) OOM 방어", "Bounded Audit Event Deque OOM Defense"),
    # Tier 2 (7)
    (2, "t2_agentragzt_merkle_prev_hash", 110, "장기 메모리 직전 해시(prev_hash) 체이닝", "Long-Term Memory Merkle prev_hash Chain"),
    (2, "t2_agentragzt_silent_edit_catch", 115, "에피소딕 메모리 무음 변조 해시 불일치 탐지", "Episodic Memory Silent Tamper Detection"),
    (2, "t2_agentragzt_chunk_lineage_dag", 120, "원본 문서-청크-임베딩 계보 DAG 추적", "Doc-Chunk-Embedding Lineage DAG Trace"),
    (2, "t2_agentragzt_topk_poison_damp", 125, "Top-K 검색 내 적대적 지배 클러스터 감쇠", "Top-K Adversarial Cluster Damping"),
    (2, "t2_agentragzt_pii_redacted_embed", 130, "임베딩 생성 전 PII/비밀키 DLP 마스킹", "Pre-Embedding PII/Secret DLP Redaction"),
    (2, "t2_agentragzt_spiffe_db_mtls", 135, "에이전트-벡터 DB 간 SPIFFE mTLS 상호인증", "Agent-to-VectorDB SPIFFE mTLS Auth"),
    (2, "t2_agentragzt_rag_canary_probe", 140, "RAG 인덱스 카나리 문서 무결성 주기 프로브", "RAG Index Canary Document Integrity Probe"),
    # Tier 3 (7)
    (3, "t3_agentragzt_opa_abac_filter", 210, "동적 OPA/ABAC 프리-필터링 벡터 검색", "Dynamic OPA/ABAC Pre-Filtered Vector Search"),
    (3, "t3_agentragzt_differential_priv", 220, "임베딩 역산 방어 차분 프라이버시 노이즈", "Embedding Inversion DP Noise Injection"),
    (3, "t3_agentragzt_cross_session_fw", 230, "세션 간 장기 메모리 전이 방화벽 격리", "Cross-Session Memory Transfer Firewall"),
    (3, "t3_agentragzt_ebpf_index_guard", 240, "eBPF LSM 벡터 스토어 파일 쓰기 보호", "eBPF LSM Vector Store Write Protection"),
    (3, "t3_agentragzt_hitl_memory_promo", 250, "고권한 시맨틱 메모리 승격 HITL 게이트", "High-Privilege Memory Promotion HITL Gate"),
    (3, "t3_agentragzt_merkle_root_audit", 260, "주기적 RAG 머클 루트 불변 감사 스냅샷", "Periodic RAG Merkle Root Audit Snapshot"),
    (3, "t3_agentragzt_rollback_snapshot", 270, "오염 탐지 시 1초 단위 벡터 스냅샷 롤백", "Poisoning Detected Vector Snapshot Rollback"),
    # Tier 4 (7)
    (4, "t4_agentragzt_5node_pqc_seal", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 증명", "5-Node RAG Provenance PQC Seal"),
    (4, "t4_agentragzt_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 프로비넌스 증명", "4-of-5 BFT RAG Provenance Quorum"),
    (4, "t4_agentragzt_tee_vector_enclv", 440, "기밀 TEE 엔클레이브 내부 암호화 벡터 검색", "Confidential TEE Encrypted Vector Search"),
    (4, "t4_agentragzt_federated_rag_zt", 460, "멀티클라우드 연합 RAG 제로 트러스트 메시", "Multi-Cloud Federated RAG Zero-Trust Mesh"),
    (4, "t4_agentragzt_formal_acl_proof", 470, "크로스-테넌트 비간섭(Non-Interference) 증명", "Formal Cross-Tenant Non-Interference Proof"),
    (4, "t4_agentragzt_isms_nist_owasp", 480, "OWASP LLM08·KISA ISMS-P·NIST AI RMF 준수", "OWASP LLM08 & ISMS-P Compliance Align"),
    (4, "t4_agentragzt_sovereign_capstn", 500, "AI 에이전트 RAG 제로 트러스트 그랜드 캡스톤", "Agent RAG Zero-Trust Grand Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTRAGZT_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 RAG 제로 트러스트 및 장기 메모리 프로비넌스 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTRAGZT_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent RAG zero-trust and long-term memory provenance specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentragzt` 🧠 RAG 제로 트러스트 & 메모리 (7) | 프로비넌스 HMAC · 테넌트 청크 고정 · IPI 태그 차단 · HTML 주석 탐지 · 스코어 범위 · TTL 86400s · 127.0.0.1 격리 / Provenance HMAC, tenant chunk bind, IPI tag block, HTML comment detection, score cap, TTL cap, and 127.0.0.1 lock |",
    1: "| `agentragzt` 🧠 RAG 제로 트러스트 & 메모리 (7) | 크로스 테넌트 ACL · 등급 대조 · 임베딩 노름 · 상수시간 비교 · 역할 사칭 차단 · 격리 풀 · 상한 로그 / Cross-tenant ACL, clearance check, embedding norm, constant-time compare, role spoofing block, quarantine pool, and bounded log |",
    2: "| `agentragzt` 🧠 RAG 제로 트러스트 & 메모리 (7) | 머클 해시 체인 · 무음 변조 탐지 · 계보 DAG · Top-K 감쇠 · 임베딩 전 DLP · SPIFFE mTLS · 카나리 프로브 / Merkle chain, silent edit detection, lineage DAG, Top-K damping, pre-embed DLP, SPIFFE mTLS, and canary probe |",
    3: "| `agentragzt` 🧠 RAG 제로 트러스트 & 메모리 (7) | OPA/ABAC 프리필터 · 차분 프라이버시 · 세션 간 방화벽 · eBPF 쓰기 보호 · HITL 승격 · 머클 스냅샷 · 롤백 / OPA/ABAC pre-filter, differential privacy, cross-session firewall, eBPF write guard, HITL gate, Merkle snapshot, and rollback |",
    4: "| `agentragzt` 🧠 RAG 제로 트러스트 & 메모리 (7) | 5노드 PQC 봉인 · 4/5 BFT 증명 · TEE 벡터 검색 · 연합 RAG 메시 · 비간섭 증명 · OWASP/ISMS-P · 그랜드 캡스톤 / 5-node PQC seal, 4/5 BFT quorum, TEE vector search, federated mesh, non-interference proof, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentragzt",
        icon="🧠",
        name_ko="AI 에이전트 RAG 제로 트러스트 & 메모리",
        name_en="Agent RAG Zero-Trust & Provenance",
        desc_ko="벡터 DB 인제스천 프로비넌스 HMAC/IPI 차단, 크로스-테넌트 ACL·임베딩 노름 가드, 장기 메모리 머클 체인 & X25519_MLKEM768 + ML-DSA-87 5노드 증명.",
        desc_en="Vector DB ingestion provenance/IPI block, cross-tenant ACL & embedding norm guard, memory Merkle chain, and 5-node PQC attestation.",
        hash_salt="vibe_agentragzt_2026",
        solver_const_prefix="AGENTRAGZT",
        prompt_marker="AGENTRAGZT_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentmcpgw` 🌐 제로 트러스트 MCP 게이트웨이 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=3990,
        new_total=4025,
    )
