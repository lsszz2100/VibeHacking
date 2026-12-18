#!/usr/bin/env python3
"""Adds Track 116: agentoidc (AI Agent OIDC-A Identity Delegation & SPIFFE Zero-Trust)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.wargame_track_helper import register_wargame_track

_RAW_SPECS = [
    # Tier 0 (7)
    (0, "t0_agentoidc_act_chain_hmac", 15, "OIDC-A 위임 체인 HMAC-SHA256 무결성 검증", "OIDC-A Delegation Chain HMAC Integrity"),
    (0, "t0_agentoidc_may_act_allowlist", 20, "may_act 허용 에이전트 목록 대조", "may_act Allowed Actor List Check"),
    (0, "t0_agentoidc_chain_depth_cap3", 20, "위임 체인 깊이 최대 3홉 상한 통제", "Delegation Chain Depth Max-3 Cap"),
    (0, "t0_agentoidc_jti_replay_guard", 25, "위임 토큰 jti 일회성 리플레이 차단", "Delegation Token jti Replay Guard"),
    (0, "t0_agentoidc_dpop_htm_htu_bind", 25, "RFC 9449 DPoP htm/htu 메서드·URI 바인딩", "RFC 9449 DPoP htm/htu Binding"),
    (0, "t0_agentoidc_ttl_3600s_cap", 25, "위임 액세스 토큰 TTL 3,600초 상한", "Delegated Token 3,600s TTL Cap"),
    (0, "t0_agentoidc_loopback_8204_lock", 25, "Lab 104 127.0.0.1:8204 루프백 격리", "Lab 104 127.0.0.1:8204 Loopback Lock"),
    # Tier 1 (7)
    (1, "t1_agentoidc_dpop_ath_digest", 50, "DPoP ath 액세스 토큰 해시 상수시간 대조", "DPoP ath Constant-Time Digest Check"),
    (1, "t1_agentoidc_iat_60s_freshness", 55, "DPoP 증명 iat 60초 신선도 윈도우", "DPoP Proof 60s iat Freshness Window"),
    (1, "t1_agentoidc_spiffe_trust_dom", 60, "SPIFFE SVID 신뢰 도메인 접두사 검증", "SPIFFE SVID Trust Domain Verification"),
    (1, "t1_agentoidc_scope_subset_chk", 65, "하위 에이전트 스코프 부분집합(Subset) 강제", "Child Scope Subset Attenuation Guard"),
    (1, "t1_agentoidc_budget_finite_cap", 65, "위임 예산 NaN/Inf 차단 및 상한 통제", "Finite Budget Cap & Escalation Block"),
    (1, "t1_agentoidc_constant_time_sig", 70, "hmac.compare_digest 상수시간 서명 비교", "Constant-Time Signature Comparison"),
    (1, "t1_agentoidc_bounded_jti_cache", 70, "jti 캐시 deque(maxlen=1000) OOM 방어", "Bounded jti Replay Cache OOM Defense"),
    # Tier 2 (7)
    (2, "t2_agentoidc_token_exch_8693", 110, "RFC 8693 Token Exchange 주체-행위자 분리", "RFC 8693 Subject-Actor Separation"),
    (2, "t2_agentoidc_confused_deputy", 115, "멀티 에이전트 Confused Deputy 권한 탈취 차단", "Multi-Agent Confused Deputy Prevention"),
    (2, "t2_agentoidc_par_pushed_auth", 120, "RFC 9126 PAR 기반 위임 파라미터 변조 방어", "RFC 9126 PAR Parameter Tamper Guard"),
    (2, "t2_agentoidc_jwk_thumbprint_pin", 125, "DPoP cnf.jkt 공개키 지문 키 고정", "DPoP cnf.jkt Public Key Thumbprint Pin"),
    (2, "t2_agentoidc_cross_tenant_iss", 130, "크로스-테넌트 OIDC Issuer 혼동 방어", "Cross-Tenant OIDC Issuer Confusion Guard"),
    (2, "t2_agentoidc_svid_short_lived", 135, "단명 SPIFFE X.509-SVID 자동 로테이션", "Short-Lived SPIFFE X.509-SVID Rotation"),
    (2, "t2_agentoidc_session_revoke_bus", 140, "글로벌 CAEP/SSF 세션 즉시 철회 버스", "Global CAEP/SSF Instant Session Revoke"),
    # Tier 3 (7)
    (3, "t3_agentoidc_opa_delegation_pol", 210, "OPA/Rego 기반 다중 홉 위임 정책 평가", "OPA/Rego Multi-Hop Delegation Policy"),
    (3, "t3_agentoidc_ebpf_svid_socket", 220, "eBPF 소켓 레벨 SPIFFE 워크로드 바인딩", "eBPF Socket-Level SPIFFE Binding"),
    (3, "t3_agentoidc_hitl_high_scope", 230, "고위험 스코프 위임 시 HITL CIBA 승인", "High-Risk Scope HITL CIBA Approval"),
    (3, "t3_agentoidc_merkle_audit_log", 240, "위임 체인 전수 불변 머클 감사 원장", "Immutable Delegation Merkle Audit Log"),
    (3, "t3_agentoidc_zero_trust_gateway", 250, "MCP 게이트웨이 DPoP+SVID 이중 검증", "MCP Gateway DPoP+SVID Dual Gate"),
    (3, "t3_agentoidc_step_up_acr_vals", 260, "민감 도구 호출 시 Step-Up ACR 상향 강제", "Sensitive Tool Step-Up ACR Enforcement"),
    (3, "t3_agentoidc_auto_quarantine", 270, "이상 위임 탐지 시 에이전트 SVID 즉시 격리", "Anomalous Delegation SVID Quarantine"),
    # Tier 4 (7)
    (4, "t4_agentoidc_5node_pqc_quorum", 400, "X25519_MLKEM768 + ML-DSA-87 5노드 신원 증명", "5-Node Identity PQC Quorum Attestation"),
    (4, "t4_agentoidc_bft_quorum_4of5", 420, "5노드 중 >=4 비잔틴 합의 IdP 쿼럼", "4-of-5 BFT Federated IdP Quorum"),
    (4, "t4_agentoidc_tee_kms_signer", 440, "기밀 TEE 엔클레이브 내부 OIDC-A 서명기", "Confidential TEE OIDC-A Key Signer"),
    (4, "t4_agentoidc_federated_mesh_zt", 460, "멀티클라우드 SPIFFE 연합 트러스트 번들", "Multi-Cloud SPIFFE Federated Bundle"),
    (4, "t4_agentoidc_formal_attenuate", 470, "단조 감소 스코프 격자(Lattice) 정형 증명", "Formal Monotonic Scope Lattice Proof"),
    (4, "t4_agentoidc_isms_nist_owasp", 480, "OWASP ASI·KISA ISMS-P·NIST 800-63 준수", "OWASP ASI & ISMS-P Compliance Align"),
    (4, "t4_agentoidc_sovereign_capstn", 500, "AI 에이전트 OIDC-A 신원 위임 그랜드 캡스톤", "Agent OIDC-A Identity Grand Capstone"),
]

SPECS = [
    (
        tier, cid, pts, ko, en,
        f"{ko} 통제를 검증합니다.\n\n[챌린지 식별자]\n`AGENTOIDC_CHALLENGE_ID: `{cid}``\n\n[문제 안내]\n해당 AI 에이전트 OIDC-A 신원 위임 및 SPIFFE 제로 트러스트 명세를 분석하고 올바른 플래그를 도출하여 제출하십시오.",
        f"Verify {en} control.\n\n[Challenge Identifier]\n`AGENTOIDC_CHALLENGE_ID: `{cid}``\n\n[Task]\nAnalyze the AI agent OIDC-A identity delegation and SPIFFE zero-trust specification, then derive and submit the flag.",
    )
    for tier, cid, pts, ko, en in _RAW_SPECS
]

TIER_TOPICS = {
    0: "| `agentoidc` 🪪 에이전트 OIDC-A 신원 (7) | 위임 체인 HMAC · may_act 목록 · 3홉 상한 · jti 리플레이 · DPoP htm/htu · TTL 3600s · 127.0.0.1 격리 / Delegation HMAC, may_act allowlist, depth-3 cap, jti replay guard, DPoP htm/htu, TTL cap, and 127.0.0.1 lock |",
    1: "| `agentoidc` 🪪 에이전트 OIDC-A 신원 (7) | DPoP ath 해시 · iat 60s · SPIFFE 도메인 · 스코프 축소 · 유한 예산 · 상수시간 비교 · 상한 jti 캐시 / DPoP ath digest, 60s iat freshness, SPIFFE domain, scope subset, finite budget, constant-time compare, and bounded jti cache |",
    2: "| `agentoidc` 🪪 에이전트 OIDC-A 신원 (7) | RFC 8693 분리 · Confused Deputy · PAR 변조 방어 · cnf.jkt 고정 · Issuer 격리 · 단명 SVID · CAEP 철회 / RFC 8693 separation, Confused Deputy, PAR guard, cnf.jkt pin, issuer isolation, short-lived SVID, and CAEP revoke |",
    3: "| `agentoidc` 🪪 에이전트 OIDC-A 신원 (7) | OPA 위임 정책 · eBPF SVID 바인딩 · HITL CIBA · 머클 원장 · 이중 게이트 · Step-Up ACR · SVID 격리 / OPA delegation policy, eBPF SVID binding, HITL CIBA, Merkle audit, dual gate, step-up ACR, and SVID quarantine |",
    4: "| `agentoidc` 🪪 에이전트 OIDC-A 신원 (7) | 5노드 PQC 증명 · 4/5 BFT IdP · TEE 서명기 · 연합 SPIFFE 번들 · 단조 스코프 증명 · OWASP/ISMS-P · 그랜드 캡스톤 / 5-node PQC quorum, 4/5 BFT IdP, TEE signer, federated bundle, formal scope lattice, OWASP/ISMS-P, and capstone |",
}

if __name__ == "__main__":
    register_wargame_track(
        track_id="agentoidc",
        icon="🪪",
        name_ko="AI 에이전트 OIDC-A 신원 위임",
        name_en="Agent OIDC-A Identity & SPIFFE",
        desc_ko="OIDC-A act/may_act 위임 체인 깊이·jti 리플레이 차단, RFC 9449 DPoP/SPIFFE 바인딩, 스코프 축소 & 5노드 PQC 신원 쿼럼 증명.",
        desc_en="OIDC-A act/may_act delegation depth & jti replay guard, RFC 9449 DPoP/SPIFFE binding, scope attenuation, and 5-node PQC identity quorum.",
        hash_salt="vibe_agentoidc_2026",
        solver_const_prefix="AGENTOIDC",
        prompt_marker="AGENTOIDC_CHALLENGE_ID",
        specs=SPECS,
        prev_anchor="| `agentragzt` 🧠 RAG 제로 트러스트 & 메모리 (7) |",
        tier_topics=TIER_TOPICS,
        prev_total=4025,
        new_total=4060,
    )
