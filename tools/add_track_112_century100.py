#!/usr/bin/env python3
"""Adds Track 112: century100 (Sovereign AI Agent Century 100 Capstone)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_century100_spiffe_domain_pin", 15, "소버린 SPIFFE 신뢰 도메인 고정", "Sovereign SPIFFE Trust Domain Pinning"),
    (0, "t0_century100_tee_debug_disable", 20, "캡스톤 TEE 디버그 모드 비활성화", "Capstone TEE Debug Mode Disable"),
    (0, "t0_century100_delegation_depth_3", 20, "에이전트 위임 깊이 상한(<=3) 강제", "Enforce Agent Delegation Depth <= 3"),
    (0, "t0_century100_wildcard_scope_block", 25, "통합 OPA 와일드카드 스코프 차단", "Unified OPA Wildcard Scope Block"),
    (0, "t0_century100_drift_finite_check", 25, "자율 복구 드리프트 유한성(NaN/Inf) 검사", "Self-Healing Drift Finiteness Check"),
    (0, "t0_century100_merkle_prev_hash", 25, "불변 감사 원장 prev_hash 체인 검증", "Immutable Ledger prev_hash Chain Check"),
    (0, "t0_century100_loopback_127_only", 25, "100개 랩 전수 127.0.0.1 루프백 격리", "100-Lab Strict 127.0.0.1 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_century100_dpop_jti_replay", 50, "DPoP RFC 9449 JTI 재전송 공격 차단", "DPoP RFC 9449 JTI Replay Prevention"),
    (1, "t1_century100_rar_fine_grained", 55, "OAuth 2.0 RAR 세분화 권한 경계", "OAuth 2.0 RAR Fine-Grained Boundaries"),
    (1, "t1_century100_rag_ipi_entropy", 60, "RAG 컨텍스트 엔트로피 IPI 방화벽", "RAG Context Entropy IPI Firewall"),
    (1, "t1_century100_cosign_slsa_tool", 65, "런타임 MCP 도구 Cosign SLSA 서명", "Runtime MCP Tool Cosign SLSA Signing"),
    (1, "t1_century100_landlock_lsm_fs", 65, "Landlock LSM 비특권 파일시스템 격리", "Landlock LSM Unprivileged FS Isolation"),
    (1, "t1_century100_ebpf_egress_allow", 70, "eBPF 소켓 소버린 이그레스 화이트리스트", "eBPF Socket Sovereign Egress Allowlist"),
    (1, "t1_century100_canary_auto_halt", 70, "카나리 오류율 5% 초과 자동 승격 중단", "Canary >5% Error Auto-Promotion Halt"),
    # Tier 2 (7)
    (2, "t2_century100_a2a_cross_tenant", 110, "A2A 프로토콜 크로스-테넌트 메모리 격리", "A2A Protocol Cross-Tenant Isolation"),
    (2, "t2_century100_zk_policy_commit", 115, "프롬프트 비노출 영지식 정책 커밋먼트", "Zero-Knowledge Prompt-Blind Policy Commit"),
    (2, "t2_century100_tdx_sev_snp_quote", 120, "Intel TDX/AMD SEV-SNP Quote 교차 증명", "TDX & SEV-SNP Cross-Quote Attestation"),
    (2, "t2_century100_kv_cache_anti_rb", 125, "봉인된 KV-Cache 에포크 Anti-Rollback", "Sealed KV-Cache Epoch Anti-Rollback"),
    (2, "t2_century100_bft_3f1_quorum", 130, "3f+1 비잔틴 합의 & Sybil 투표 차단", "3f+1 BFT Consensus & Sybil Rejection"),
    (2, "t2_century100_circuit_breaker_cap", 135, "연쇄 장애 서킷 브레이커 & 피해 반경 상한", "Cascading Circuit Breaker & Blast Cap"),
    (2, "t2_century100_worm_pii_redact", 140, "WORM 포렌식 볼트 & 자동 PII 마스킹", "WORM Forensic Vault & Auto PII Redact"),
    # Tier 3 (7)
    (3, "t3_century100_constant_time_ntt", 210, "상수시간 NTT & 캐시 부채널 지터링", "Constant-Time NTT & Cache Side-Channel"),
    (3, "t3_century100_ebpf_tetragon_kill", 220, "Tetragon eBPF 0ms 비인가 execve 차단", "Tetragon eBPF 0ms Unauthorized Exec Kill"),
    (3, "t3_century100_cua_dom_ocr_guard", 230, "CUA 브라우저 DOM/OCR 시각적 주입 방어", "CUA Browser DOM/OCR Visual IPI Guard"),
    (3, "t3_century100_cxl_tdisp_ide_enc", 240, "CXL 3.1 TDISP & PCIe IDE AES-GCM-256", "CXL 3.1 TDISP & PCIe IDE Encryption"),
    (3, "t3_century100_fed_dp_sgd_krum", 250, "연합학습 Multi-Krum & DP-SGD 예산 통제", "Federated Multi-Krum & DP-SGD Budget"),
    (3, "t3_century100_pqc_firmware_dice", 260, "DICE 하드웨어 RoT & ML-DSA-87 펌웨어", "DICE Hardware RoT & ML-DSA-87 Firmware"),
    (3, "t3_century100_hitl_g3_approval", 270, "고위험 자율 조치 G3 인간 승인 게이트", "High-Risk Autonomous G3 HITL Gate"),
    # Tier 4 (7)
    (4, "t4_century100_5node_pqc_seal", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 봉인", "5-Node Sovereign Century PQC Seal"),
    (4, "t4_century100_cross_cloud_spiffe", 420, "멀티클라우드 SPIFFE 연합 제로 트러스트", "Multi-Cloud SPIFFE Zero-Trust Federation"),
    (4, "t4_century100_autonomous_immune", 440, "0-Day 탐지 기반 자율 방어 시그니처 합성", "Zero-Day Autonomous Immune Synthesis"),
    (4, "t4_century100_formal_tla_safety", 460, "소버린 에이전트 상태 머신 형식 안전성", "Formal Sovereign Agent Safety Proof"),
    (4, "t4_century100_airgap_offline_ops", 470, "에어갭 폐쇄망 완전 오프라인 작전 검증", "Air-Gapped Offline Operations Verification"),
    (4, "t4_century100_isms_nist_owasp", 480, "KISA ISMS-P·NIST CSF 2.0·OWASP 통합 준수", "ISMS-P, NIST CSF 2.0 & OWASP Alignment"),
    (4, "t4_century100_grand_sovereign_100", 500, "100대 골든 랩 소버린 에이전트 그랜드 캡스톤", "100 Golden Labs Sovereign Grand Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통합 통제를 검증합니다.\n\n[챌린지 식별자]\n`CENTURY100_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 100랩 소버린 캡스톤 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} unified control.\n\n[Challenge Identifier]\n`CENTURY100_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the 100-lab sovereign capstone specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `century100` 🏆 소버린 100랩 캡스톤 (7) | SPIFFE 도메인 고정 · TEE 디버그 비활성화 · 위임 깊이 <=3 · 와일드카드 차단 · 드리프트 유한성 · 머클 prev_hash · 127.0.0.1 격리 / SPIFFE pinning, TEE debug off, depth <=3, wildcard deny, finite drift, Merkle link, and 127.0.0.1 isolation |",
    1: "| `century100` 🏆 소버린 100랩 캡스톤 (7) | DPoP JTI 재전송 차단 · RAR 권한 경계 · RAG 엔트로피 방화벽 · Cosign SLSA 도구 · Landlock LSM · eBPF 이그레스 · 카나리 자동 중단 / DPoP JTI, RAR scope, RAG IPI firewall, Cosign SLSA, Landlock LSM, eBPF egress, and canary halt |",
    2: "| `century100` 🏆 소버린 100랩 캡스톤 (7) | A2A 크로스 테넌트 · 영지식 정책 커밋 · TDX/SEV-SNP 교차 증명 · KV Anti-Rollback · 3f+1 BFT 합의 · 서킷 브레이커 · WORM PII 마스킹 / A2A isolation, ZK policy commit, TDX/SNP quote, KV anti-rollback, 3f+1 BFT, circuit breaker, and WORM PII |",
    3: "| `century100` 🏆 소버린 100랩 캡스톤 (7) | 상수시간 NTT · Tetragon 0ms 차단 · CUA DOM/OCR 방어 · CXL TDISP IDE · 연합학습 Multi-Krum · DICE 펌웨어 RoT · G3 HITL 승인 / Constant-time NTT, Tetragon kill, CUA guard, CXL TDISP, Multi-Krum DP-SGD, DICE RoT, and G3 HITL |",
    4: "| `century100` 🏆 소버린 100랩 캡스톤 (7) | 5노드 PQC 봉인 · 멀티클라우드 SPIFFE 연합 · 자율 면역 합성 · 형식 안전성 증명 · 에어갭 오프라인 작전 · ISMS-P/NIST 통합 · 100랩 그랜드 캡스톤 / 5-node PQC seal, multi-cloud SPIFFE, immune synthesis, formal safety, air-gap ops, ISMS-P/NIST, and 100-lab capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="century100",
        icon="🏆",
        name_ko="소버린 에이전트 100랩 그랜드 캡스톤",
        name_en="Sovereign Agent Century 100 Capstone",
        desc_ko="SPIFFE+TEE 통합 신원, OPA+DPoP 위임+eBPF 정책, 자율 복구 머클 원장 및 X25519_MLKEM768 + ML-DSA-87 5노드 소버린 센츄리 봉인.",
        desc_en="Unified SPIFFE+TEE identity, OPA+DPoP+eBPF policy, self-healing Merkle ledger, and 5-node sovereign century PQC seal.",
        hash_salt="vibe_century100_2026",
        solver_const_prefix="CENTURY100",
        prompt_marker="CENTURY100_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentpolicy` 🛡️ 스웜 정책 가드 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=3885,
        new_total=3920,
    )
